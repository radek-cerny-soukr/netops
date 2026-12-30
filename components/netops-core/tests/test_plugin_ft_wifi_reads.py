"""Plugin modules wifi_reads and schema_operation against results pinned from the original Helper functions.

fixtures/ft_wifi_reads_pinned.json holds, per scenario of ft_wifi_reads_cases, the result and the log of the
role-service calls of the original role functions (one-off parity run, see RESULT of the task). The test
compares the plugin functions with those values directly; it never computes an expectation by the algorithm
under test and does not import a role.
"""
from __future__ import annotations

import functools
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core.plugins.ft.read import schema_operation, wifi_reads, wifi_rest
from netops_core.plugins.ft.read.wifi_rest import RestError

import ft_wifi_reads_cases as C

PINNED = json.loads((Path(__file__).parent / "fixtures" / "ft_wifi_reads_pinned.json").read_text())


# The plugin names only FortiOS in its own platform check; the dispatcher of the role keeps the original text.
PLUGIN_MESSAGES = {"triage_other_platform": (
    "unsupported_platform: wifi_triage supports FortiOS, Ruckus Unleashed and Catalyst 9800 targets",
    "unsupported_platform: wifi_triage supports FortiOS targets only")}


class EgressDenied(ValueError):
    pass


def _digest(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def run_new_wifi(name, unit, args, answers, before_mode, monkeypatch):
    """Run one scenario through the plugin functions; returns (outcome, log)."""
    args = dict(args)
    world = C.World(dict(answers), None, rest=RestError, egress=EgressDenied)
    if before_mode == "seconds":
        world.before = lambda endpoint: 1.5
    elif before_mode == "stop":
        def stop(endpoint):
            raise RuntimeError("shared budget exhausted")
        world.before = stop
    before_read = world.before_read if world.before is not None else None
    a = C.auth(args.pop("platform", "fortinet"), args.pop("token", C.TOKEN))
    pages, relevance = C.pages_fakes(world), C.relevance_fakes()

    def rest(auth_, reads, before=None):
        return wifi_reads.rest_result(auth_, [tuple(read) for read in reads], before, read=world.read, now=world.now,
                                      sanitize_object=C.fake_sanitize, egress_denied=EgressDenied)

    def clients(auth_, ssid=None, ap=None, mac=None, ip=None, name=None, before=None):
        return wifi_reads.clients_result(auth_, ssid, ap, mac, ip, name, before, rest_result=rest,
                                         sanitize_object=C.fake_sanitize)

    if unit == "rest_result":
        call = lambda: rest(a, args["reads"], before_read)
    elif unit == "clients_result":
        call = lambda: clients(a, before=before_read, **args)
    elif unit == "policy_hits":
        call = lambda: wifi_reads.firewall_policy_hits(a, **args, rest_result=lambda x, y: rest(x, y), pages=pages)
    elif unit == "fortiswitch_overview":
        call = lambda: wifi_reads.fortiswitch_overview(a, rest_result=lambda x, y: rest(x, y))
    elif unit == "wifi_rogue":
        call = lambda: wifi_reads.wifi_rogue(a, **args, rest_result=lambda x, y: rest(x, y), pages=pages, relevance=relevance)
    elif unit == "wifi_get":
        services = SimpleNamespace(auth=a)
        document = {"version": args.get("version"), "marker": 1}

        def fake_get(svc, endpoint, **options):
            world.log.append(["wifi_rest.get", endpoint, sorted(options)])
            return document

        def fake_parse(endpoint, doc, *, services, include_vlan=False):
            world.log.append(["wifi_rest.parse_counted", endpoint, include_vlan])
            return [{"endpoint": endpoint, "vlan": include_vlan}], 3
        monkeypatch.setattr(wifi_rest, "get", fake_get)
        monkeypatch.setattr(wifi_rest, "parse_counted", fake_parse)
        cancelled = (lambda: False) if args.get("cancel") else None
        call = lambda: wifi_reads.wifi_get(services, args["endpoint"], args.get("budget_seconds"),
                                           planned=args.get("planned", False), cancelled=cancelled,
                                           digest_text=_digest)
    elif unit == "triage":
        triage, read_query, run_triage = C.triage_fakes(world)
        call = lambda: wifi_reads.triage_wifi_fortios(
            a, args.get("mac"), args.get("ip"), args.get("summary", False), args.get("name"),
            args.get("history_limit", 100), args.get("history_offset", 0), triage=triage, read_query=read_query,
            policy_scope_error=C.PolicyScope, run_triage=run_triage, rest_result=lambda x, y: rest(x, y),
            clients_result=lambda x, **kw: clients(x, **kw),
            station_sample=lambda x: {"sample": True, "target": x.alias})
    else:
        raise AssertionError(unit)
    return C.outcome(call), C.jsonable(world.log)


@pytest.mark.parametrize("scenario", C.SCENARIOS, ids=[item[0] for item in C.SCENARIOS])
def test_wifi_reads_match_the_original(scenario, monkeypatch):
    name, unit, args, answers, before = scenario
    result, log = run_new_wifi(name, unit, args, answers, before, monkeypatch)
    pinned = PINNED["wifi"][name]
    if name in PLUGIN_MESSAGES:
        # the original refusal names every family of the role's dispatcher, which keeps that text
        assert pinned["outcome"]["message"] == PLUGIN_MESSAGES[name][0]
        pinned = {**pinned, "outcome": {**pinned["outcome"], "message": PLUGIN_MESSAGES[name][1]}}
    assert result == pinned["outcome"]
    assert log == pinned["log"]


def run_new_schema(name, arguments, plan, registry, monkeypatch):
    world = C.SchemaWorld(plan)
    world.OutputLimit = schema_operation.OutputLimitError
    if registry:
        monkeypatch.setenv("NETOPS_SCHEMA_REGISTRY", "/registry.json")
    else:
        monkeypatch.delenv("NETOPS_SCHEMA_REGISTRY", raising=False)
    reader = world.reader()
    arguments = dict(arguments)
    a = C.auth()
    if arguments.pop("preload", None) == "cached":
        key = (*C.schema_cache_key_for(world, a, arguments), arguments["content_sha256"])
        world.cache[key] = (0, "x" * 40)
    ops = schema_operation.SchemaOps(
        ssh_cache_key=world.ssh_cache_key, secret_forms=world.secret_forms, schema_page=world.schema_page,
        redact_report=world.redact_report, transport_cause=world.transport_cause,
        transport_failure=world.transport_failure, read_from_device=world.read_from_device,
        cli_refused=world.cli_refused, bounded_consumer=world.bounded_consumer,
        load_continuation=world.load_continuation, store_cached=world.store_cached, drop_cached=world.drop_cached,
        unnamed_refusal=world.unnamed_refusal, expired_refusal=world.expired_refusal,
        capture_limit=C.SCHEMA_CAPTURE_LIMITS.get(name, 300))
    result = C.outcome(lambda: schema_operation.schema_read(
        a, arguments["path"], arguments["view"], arguments["vdom"], arguments["owners"], arguments["offset"],
        arguments["max_bytes"], arguments.get("content_sha256"), reader=reader, ops=ops))
    return result, C.jsonable(world.log)


@pytest.mark.parametrize("scenario", C.SCHEMA_SCENARIOS, ids=[item[0] for item in C.SCHEMA_SCENARIOS])
def test_schema_read_matches_the_original(scenario, monkeypatch):
    name, arguments, plan, registry = scenario
    result, log = run_new_schema(name, arguments, plan, registry, monkeypatch)
    pinned = PINNED["schema"][name]
    assert result == pinned["outcome"]
    assert log == pinned["log"]


def test_schema_cache_and_continuation_keys_match_the_original(monkeypatch):
    world = C.SchemaWorld({})
    reader = world.reader()
    a = C.auth()
    arguments = {"path": "system global", "view": "show", "vdom": None, "owners": None}
    library = reader.binding(a)
    key = schema_operation.schema_cache_key(a, library, "system global", "show", None, [], ssh_cache_key=world.ssh_cache_key)
    continuation = schema_operation.schema_continuation_key(a, arguments, reader=reader, ssh_cache_key=world.ssh_cache_key)
    assert key == continuation == tuple(PINNED["keys"]["plain"])
    scoped = schema_operation.schema_continuation_key(
        a, {**arguments, "vdom": "root", "owners": ["a", "b"]}, reader=reader, ssh_cache_key=world.ssh_cache_key)
    assert scoped == tuple(PINNED["keys"]["scoped"])
    with pytest.raises(ValueError, match="view must be show or get"):
        schema_operation.schema_continuation_key(a, {**arguments, "view": "diff"}, reader=reader,
                                                 ssh_cache_key=world.ssh_cache_key)


def test_capture_text_masks_every_secret_and_cleans_the_prompt():
    text = schema_operation.schema_capture_text(b"config a pw-SECRET-0002 end \xff\n", C.auth(),
                                                secret_forms=lambda a: a.redaction_secrets)
    assert text == PINNED["capture"]["text"]
    assert "pw-SECRET-0002" not in text and "<REDACTED>" in text


def test_the_modules_are_pure_plugin_code():
    for module in (wifi_reads, schema_operation):
        source = Path(module.__file__).read_text()
        assert "netops_helper" not in source and "netops_admin" not in source and "netops_auditor" not in source


def test_a_paged_fresh_schema_read_stores_its_snapshot_for_the_continuation(monkeypatch):
    """The scenario fits under the safety cap, so the page is cut and the continuation is stored (it used to stop at the cap)."""
    scenario = next(item for item in C.SCHEMA_SCENARIOS if item[0] == "schema_fresh_paged_store")
    name, arguments, plan, registry = scenario
    result, log = run_new_schema(name, arguments, plan, registry, monkeypatch)
    page = result["result"]
    assert page["ok"] is True and page["next_offset"] == 1000 and page["returned_bytes"] == 1000
    stored = [entry for entry in log if entry[0] == "store"]
    assert len(stored) == 1 and stored[0][2] == 0 and stored[0][3] == [C.PASSWORD]
    # the scenario with the low cap still stops at it
    over = next(item for item in C.SCHEMA_SCENARIOS if item[0] == "schema_result_over_cap")
    assert run_new_schema(*over, monkeypatch)[0] == {"raised": "ValueError", "message": "schema result exceeds its safety cap"}


def test_rest_records_never_carry_the_token_or_the_password(monkeypatch):
    scenario = next(item for item in C.SCENARIOS if item[0] == "rest_secrets_in_records")
    name, unit, args, answers, before = scenario
    result, _ = run_new_wifi(name, unit, args, answers, before, monkeypatch)
    dumped = json.dumps(result)
    assert C.TOKEN not in dumped and C.PASSWORD not in dumped
    # the marker stands where the secret was; the field names and the other values stay
    record = result["result"]["records"][0]
    assert record["note"] == "<REDACTED>" and record["hostname"] == "host-<REDACTED>-x"
    assert record["nested"] == {"list": ["<REDACTED>", "keep-me", {"deep": "<REDACTED>"}]}
    assert result["result"]["access_points"][0]["radio"][0]["label"] == "r-<REDACTED>"


@pytest.mark.parametrize("stages,refunds", [
    ((), ["unsent", "unopened"]), (("open",), ["unsent"]), (("open", "sent"), []),
])
def test_interrupted_monitor_returns_only_unused_reservations(stages, refunds):
    from netops_core.plugins.ft.read import engine_steps

    class Cancelled(BaseException):
        pass

    returned = []
    transport = object()
    stop = object()

    def get(request, *, services):
        assert services is transport and request["cancelled"] is stop
        assert request["budget_seconds"] == 2.5 and request["planned"]
        for stage in stages:
            request["reached"](stage)
        raise Cancelled

    with pytest.raises(Cancelled):
        engine_steps.monitor_get(wifi_rest.DEVICES, 2.5, planned=True, cancellation=lambda: stop,
                                 reservation=(lambda: returned.append("unsent"), lambda: returned.append("unopened")),
                                 transport=lambda: transport, digest=_digest, get=get)
    assert returned == refunds


def test_preflight_returns_the_charge_without_starting_the_transport():
    from netops_core.plugins.ft.read import engine_steps

    class PreflightError(RuntimeError):
        pass

    log = []
    target = C.auth()

    def refused(endpoint, **options):
        log.append(("audit", endpoint, options))
        raise PreflightError

    def before(auth, endpoint):
        assert auth is target
        log.append(("charge", endpoint))
        return 0.5

    with pytest.raises(PreflightError):
        engine_steps.rest_result(
            SimpleNamespace(now=lambda: "unused", sanitize_object=C.fake_sanitize),
            target, (("devices", wifi_rest.DEVICES), ("second", wifi_rest.SWITCH_STATUS)), before,
            assemble=lambda request: wifi_reads.rest_result(**request), audited_get=refused,
            preflight_error=PreflightError, egress_denied=EgressDenied,
            reservation=lambda: (lambda: log.append("unsent"), lambda: log.append("unopened")))
    assert log == [("charge", wifi_rest.DEVICES), ("audit", wifi_rest.DEVICES, {"budget_seconds": 0.5}),
                   "unsent", "unopened"]
