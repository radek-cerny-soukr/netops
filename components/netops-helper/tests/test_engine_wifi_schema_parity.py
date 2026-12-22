"""The Helper engine's FortiOS REST reads and its schema read answer as the 1.0.23 engine did.

`fixtures/k_parity/wifi_schema.json` holds the results and the logs of the calls to the role's own services that were
recorded from the 1.0.23 engine (`fortios_wifi_get`, `_wifi_rest_result`, `_wifi_clients_result`, `firewall_policy_hits`,
`fortiswitch_overview`, `wifi_rogue`, the FortiOS branch of `triage_wifi`, `schema_read`, `_schema_cache_key`,
`_schema_continuation_key`, `_schema_capture_text`) before the engine handed them to the plugin. The scenarios
(`support/wifi_schema_cases.py`) run through the real engine functions; only what the role itself reads or calls
(the REST GET, the device session, the page cache, the triage module) is replaced by the stand-ins of the recording.
"""
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core.plugins.ft.read import schema_operation, wifi_rest as plugin_rest
from netops_helper import engine, switch_pages, triage_wifi, wifi_relevance
from netops_core.plugins.ft.read import schema_read
from support import wifi_schema_cases as C
from support.k_parity import load

REFERENCE = load("wifi_schema")

# SHA-256 of the reference recorded from the 1.0.23 engine (`486e505bd`); the replay below is meaningless if it moves.
PIN_SHA256 = "3b8be8de03066d887328b1857e32919dd34c69481ae779471bd4a98bc96d2c51"


def test_the_replayed_reference_is_the_recorded_one():
    path = Path(__file__).parent / "fixtures" / "k_parity" / "wifi_schema.json"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == PIN_SHA256


def _digest(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _replay_wifi(scenario, monkeypatch):
    name, unit, args, answers, before_mode = scenario
    args = dict(args)
    world = C.World(dict(answers), None, rest=plugin_rest.RestError, egress=engine.EgressScopeError)
    if before_mode == "seconds":
        world.before = lambda endpoint: 1.5
    elif before_mode == "stop":
        def stop(endpoint):
            raise RuntimeError("shared budget exhausted")
        world.before = stop
    before_read = world.before_read if world.before is not None else None
    auth = C.auth(args.pop("platform", "fortinet"), args.pop("token", C.TOKEN))
    pages = C.pages_fakes(world)
    relevance = C.relevance_fakes()
    from netops_helper import proxy_sanitize

    monkeypatch.setattr(proxy_sanitize, "sanitize_object", C.fake_sanitize)
    monkeypatch.setattr(engine, "_triage_now", world.now)
    if unit != "wifi_get":
        monkeypatch.setattr(engine, "fortios_wifi_get", lambda checked, endpoint, **options: world.read(endpoint, **options))
    monkeypatch.setattr(switch_pages, "validate", pages.validate)
    monkeypatch.setattr(switch_pages, "page", pages.page)
    for attribute in ("relevant_contexts", "group_bssid", "context_status", "observation_signal", "scoped_observation"):
        monkeypatch.setattr(wifi_relevance, attribute, getattr(relevance, attribute))

    if unit == "rest_result":
        call = lambda: engine._wifi_rest_result(auth, [tuple(read) for read in args["reads"]], before_read)
    elif unit == "clients_result":
        call = lambda: engine._wifi_clients_result(auth, before_read=before_read, **args)
    elif unit == "policy_hits":
        call = lambda: engine.firewall_policy_hits.__wrapped__(auth, **args)
    elif unit == "fortiswitch_overview":
        call = lambda: engine.fortiswitch_overview.__wrapped__(auth)
    elif unit == "wifi_rogue":
        call = lambda: engine.wifi_rogue.__wrapped__(auth, **args)
    elif unit == "wifi_get":
        document = {"version": args.get("version"), "marker": 1}

        def fake_get(services, endpoint, **options):
            assert services.auth is auth
            world.log.append(["wifi_rest.get", endpoint, sorted(options)])
            return document

        def fake_parse(endpoint, doc, *, services, include_vlan=False):
            world.log.append(["wifi_rest.parse_counted", endpoint, include_vlan])
            return [{"endpoint": endpoint, "vlan": include_vlan}], 3
        monkeypatch.setattr(plugin_rest, "get", fake_get)
        monkeypatch.setattr(plugin_rest, "parse_counted", fake_parse)
        monkeypatch.setattr(engine, "digest_text", _digest)
        monkeypatch.setattr(engine, "_active_read_budget",
                            lambda: SimpleNamespace(cancelled=lambda: False) if args.get("cancel") else None)
        if args.get("planned"):
            monkeypatch.setattr(engine, "_PLANNED_SOURCES", SimpleNamespace(get=lambda: []))
        call = lambda: engine.fortios_wifi_get.__wrapped__(auth, args["endpoint"], args.get("budget_seconds"))
    elif unit == "triage":
        triage, read_query, run_triage = C.triage_fakes(world)
        for attribute in ("validate_history", "valid_mac", "valid_ip", "run", "overview", "full_page"):
            monkeypatch.setattr(triage_wifi, attribute, getattr(triage, attribute))
        monkeypatch.setattr(engine, "triage_wifi_read", lambda checked, platform, query, parameters: read_query(query, parameters))
        monkeypatch.setattr(engine, "_run_triage", run_triage)
        monkeypatch.setattr(engine, "PolicyScopeError", C.PolicyScope)
        monkeypatch.setattr(engine, "_wifi_station_sample", lambda checked: {"sample": True, "target": checked.alias})
        call = lambda: engine.triage_wifi.__wrapped__(
            auth, args.get("mac"), args.get("ip"), args.get("summary", False), args.get("name"),
            args.get("history_limit", 100), args.get("history_offset", 0))
    else:
        raise AssertionError(unit)
    return C.outcome(call), C.jsonable(world.log)


@pytest.mark.parametrize("scenario", C.SCENARIOS, ids=[item[0] for item in C.SCENARIOS])
def test_wifi_reads_match_the_reference(scenario, monkeypatch):
    result, log = _replay_wifi(scenario, monkeypatch)
    pinned = REFERENCE["wifi"][scenario[0]]
    assert result == pinned["outcome"]
    assert log == pinned["log"]


def _replay_schema(scenario, monkeypatch):
    name, arguments, plan, registry = scenario
    world = C.SchemaWorld(plan)
    world.OutputLimit = schema_operation.OutputLimitError
    if registry:
        monkeypatch.setenv("NETOPS_SCHEMA_REGISTRY", "/registry.json")
    else:
        monkeypatch.delenv("NETOPS_SCHEMA_REGISTRY", raising=False)
    reader = world.reader()
    for attribute in ("binding", "selectors", "verify_status", "snapshot", "MAX_SNAPSHOT"):
        method = getattr(reader, attribute)
        if callable(method):
            monkeypatch.setattr(schema_read, attribute, lambda *args, _fn=method, **kw: _fn(
                *args, **{k: v for k, v in kw.items() if k == "current_vdom"}))
        else:
            monkeypatch.setattr(schema_read, attribute, method)
    arguments = dict(arguments)
    auth = C.auth()
    if arguments.pop("preload", None) == "cached":
        key = (*C.schema_cache_key_for(world, auth, arguments), arguments["content_sha256"])
        world.cache[key] = (0, "x" * 40)
    from netops_helper import configuration

    monkeypatch.setattr(engine, "_ssh_cache_key", world.ssh_cache_key)
    monkeypatch.setattr(engine, "_redaction_secret_forms", world.secret_forms)
    monkeypatch.setattr(engine, "_schema_page", world.schema_page)
    monkeypatch.setattr(engine, "_redact_schema_report", world.redact_report)
    monkeypatch.setattr(engine, "_transport_cause", world.transport_cause)
    monkeypatch.setattr(engine, "_transport_failure", world.transport_failure)
    monkeypatch.setattr(engine, "read_from_device", world.read_from_device)
    monkeypatch.setattr(engine, "_cli_refused", world.cli_refused)
    monkeypatch.setattr(configuration, "bounded_consumer", world.bounded_consumer)
    monkeypatch.setattr(engine, "_load_continuation", world.load_continuation)
    monkeypatch.setattr(engine, "_store_cached_ssh_output", world.store_cached)
    monkeypatch.setattr(engine, "_drop_cached_ssh_output", world.drop_cached)
    monkeypatch.setattr(engine, "_pagination_refused", lambda message: (
        world.unnamed_refusal() if message == engine._SCHEMA_SNAPSHOT_UNNAMED else world.expired_refusal()))
    monkeypatch.setattr(engine, "_SSH_CAPTURE_MAX_BYTES", C.SCHEMA_CAPTURE_LIMITS.get(name, 300))
    result = C.outcome(lambda: engine.schema_read.__wrapped__(
        auth, arguments["path"], arguments["view"], arguments["vdom"], arguments["owners"], arguments["offset"],
        arguments["max_bytes"], arguments.get("content_sha256")))
    return result, C.jsonable(world.log)


@pytest.mark.parametrize("scenario", C.SCHEMA_SCENARIOS, ids=[item[0] for item in C.SCHEMA_SCENARIOS])
def test_schema_read_matches_the_reference(scenario, monkeypatch):
    result, log = _replay_schema(scenario, monkeypatch)
    pinned = REFERENCE["schema"][scenario[0]]
    assert result == pinned["outcome"]
    assert log == pinned["log"]


def test_schema_keys_match_the_reference(monkeypatch):
    world = C.SchemaWorld({})
    reader = world.reader()
    for attribute in ("binding", "selectors", "verify_status", "snapshot", "MAX_SNAPSHOT"):
        method = getattr(reader, attribute)
        if callable(method):
            monkeypatch.setattr(schema_read, attribute, lambda *args, _fn=method, **kw: _fn(
                *args, **{k: v for k, v in kw.items() if k == "current_vdom"}))
        else:
            monkeypatch.setattr(schema_read, attribute, method)
    monkeypatch.setattr(engine, "_ssh_cache_key", world.ssh_cache_key)
    auth = C.auth()
    arguments = {"path": "system global", "view": "show", "vdom": None, "owners": None}
    library = reader.binding(auth)
    key = engine._schema_cache_key(auth, library, "system global", "show", None, [])
    assert key == engine._schema_continuation_key(auth, arguments) == tuple(REFERENCE["keys"]["plain"])
    assert engine._schema_continuation_key(
        auth, {**arguments, "vdom": "root", "owners": ["a", "b"]}) == tuple(REFERENCE["keys"]["scoped"])
    with pytest.raises(ValueError, match="view must be show or get"):
        engine._schema_continuation_key(auth, {**arguments, "view": "diff"})


def test_schema_capture_text_matches_the_reference(monkeypatch):
    monkeypatch.setattr(engine, "_redaction_secret_forms", lambda auth: auth.redaction_secrets)
    text = engine._schema_capture_text(b"config a pw-SECRET-0002 end \xff\n", C.auth())
    assert text == REFERENCE["capture"]["text"]
    assert "pw-SECRET-0002" not in text and "<REDACTED>" in text


def test_the_json_of_a_result_is_what_was_recorded():
    # The scenarios themselves are the recorded ones: a changed scenario would need a new recording.
    assert sorted(REFERENCE["wifi"]) == sorted(item[0] for item in C.SCENARIOS)
    assert sorted(REFERENCE["schema"]) == sorted(item[0] for item in C.SCHEMA_SCENARIOS)
    assert set(REFERENCE["keys"]) == {"plain", "scoped"}


def test_schema_redacts_credentials_before_caching_and_paging(monkeypatch, tmp_path):
    import json
    from dataclasses import replace
    from test_schema_read import auth, registry

    path, _ = registry(tmp_path)
    monkeypatch.setenv("NETOPS_SCHEMA_REGISTRY", str(path))
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    target = replace(auth(), fortios_rest_token=C.TOKEN)
    status = "Version: FortiGate-VM64-KVM v8.0.0,build0167,release\nCurrent virtual domain: root\n"
    body = "config firewall address\n" + "".join(
        f' edit "obj{i}"\n  set comment "before {target.secret} {C.TOKEN} after"\n next\n'
        for i in range(40)) + "end\n"
    commands = []

    def read(target, platform, command, **options):
        commands.append(command)
        return 0, status if command == "get system status" else body

    monkeypatch.setattr(engine, "read_from_device", read)
    pages = []
    offset, digest = 0, None
    while True:
        page = engine.schema_read(target, "firewall address", "get", None, None, offset, 1000, digest)
        assert page["ok"] and all(secret not in json.dumps(page) for secret in (target.secret, C.TOKEN))
        assert all(secret not in page["untrusted_device_output"] for secret in (target.secret, C.TOKEN))
        pages.append(page["untrusted_device_output"])
        if not offset:
            cached, = engine._SSH_PAGE_CACHE.values()
        if page["complete"]:
            break
        assert page["next_offset"] > offset
        offset, digest = page["next_offset"], page["content_sha256"]
    assert commands == ["get system status", "show full-configuration"]
    assert not engine._SSH_PAGE_CACHE
    text = "".join(pages)
    assert len(pages) > 1 and text == cached[2] and _digest(text) == digest
    assert target.secret not in text and C.TOKEN not in text
    assert "before" in text and "after" in text and "<REDACTED>" in text
    assert len(json.loads(text)["objects"]) == 40
