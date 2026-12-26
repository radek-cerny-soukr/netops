"""Replay the 1.0.23 triage and overview transcripts at the Helper boundary."""
from contextlib import nullcontext
from unittest.mock import patch
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from release_pins import without_added_builds

from netops_helper import engine, triage_flow, triage_health, triage_routing
from netops_core.plugins.ft.read import wifi_rest
from netops_helper.auth import PolicyScopeError as ScopeError
from support.shells import patch_recipe, recipes as diag

REFERENCE = Path(__file__).parents[2] / "netops-core/tests/fixtures/triage_plan_pins.json"
PINS = json.loads(REFERENCE.read_bytes())


def test_reference_digest():
    assert hashlib.sha256(REFERENCE.read_bytes()).hexdigest() == "e4f3869e5650389c33c70f10d7a0be0e5bd4845befa2189033da897112a999e8"


SECRET = "wire-test-password"
ALIAS = "wire-test"
CLOCK_KEYS = {"started_at", "finished_at", "captured_at"}

STATUS_DISABLE = "Version: FortiGate-60F v7.6.8,build3744,260115 (GA.M)\nVirtual domain configuration: disable\n"
STATUS_MULTI = ("Version: FortiGate-60F v7.6.8,build3744,260115 (GA.M)\nVirtual domain configuration: multiple\n"
                "Current virtual domain: lan\n")
STATUS_MULTI_ONE = STATUS_MULTI + "Virtual domains status: 1 in NAT mode, 0 in TP mode\n"


def strip(value):
    if isinstance(value, dict):
        return {key: strip(item) for key, item in value.items() if key not in CLOCK_KEYS}
    if isinstance(value, list):
        return [strip(item) for item in value]
    return value


def sha(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def answer(text):
    return {"ok": True, "text": text, "content_sha256": sha(text)}


def brief(item):
    return {key: item[key] for key in ("ok", "reason", "error_code", "detail") if key in item}


# --- scoped_triage ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name,status,inventory,ok", [
    ("scoped_disable", STATUS_DISABLE, {}, True),
    ("scoped_multi_enrolled", STATUS_MULTI, {"diagnostic_vdoms": ("lan",)}, True),
    ("scoped_multi_not_enrolled", STATUS_MULTI, {"diagnostic_vdoms": ("dmz",)}, True),
    ("scoped_multi_only_session_vdom", STATUS_MULTI_ONE, {"diagnostic_vdoms": ("dmz",)}, True),
    ("scoped_multi_no_inventory", STATUS_MULTI, {}, True),
    ("scoped_unverified", "no scope here\n", {}, True),
    ("scoped_status_failed", STATUS_DISABLE, {}, False),
])
def test_scoped_triage_follows_the_vdom_scope_of_its_status_read(name, status, inventory, ok):
    calls = []

    def read(query, *args):
        calls.append(query)
        return {"ok": ok, "text": status} if query == "system_status" else {"ok": True, "text": "x"}

    def execute(scoped):
        first = scoped("system_status")
        holder = engine._TRIAGE_SCOPE.get()
        second = scoped("ipsec_summary")
        return {"ok": True, "first": first["ok"], "second": second["ok"], "scope": holder["scope"]}

    auth = SimpleNamespace(alias=ALIAS, ssh_platform="fortinet", read_inventory=inventory)
    result = engine._scoped_triage(auth, "triage_vpn", read, execute)
    assert {"result": result, "calls": calls} == PINS[name]
    assert engine._TRIAGE_SCOPE.get() is None


def sources():
    return [{"profile": "fortinet", "query": "route_lookup", "parameters": {"address": "192.0.2.1"},
             "transport": "ssh", "required": True},
            {"profile": "fortinet", "query": "system_status", "parameters": {}, "transport": "ssh", "required": True},
            {"profile": "fortinet", "query": "managed_ap", "parameters": {}, "transport": "https", "required": True}]


PROOF = {"vdom_mode": "multiple", "vdom": "lan", "data_scope": "vdom", "projection": "p", "other": 1}


@pytest.mark.parametrize("name,profile,query,parameters,result,transport", [
    ("planned_route", "fortinet", "route_lookup", {"address": "192.0.2.1"}, PROOF, "ssh"),
    ("planned_disable", "fortinet", "route_lookup", {"address": "192.0.2.1"}, {"vdom_mode": "disable", "vdom": "root"}, "ssh"),
    ("planned_no_vdom", "fortinet", "route_lookup", {"address": "192.0.2.1"}, {"data_scope": "x"}, "ssh"),
    ("planned_status_needs_none", "fortinet", "system_status", {}, PROOF, "ssh"),
    ("planned_https", "fortinet", "managed_ap", {}, PROOF, "https"),
    ("planned_other_profile", "fortiadc", "route_lookup", {"address": "192.0.2.1"}, PROOF, "ssh"),
    ("planned_other_params", "fortinet", "route_lookup", {"address": "192.0.2.2"}, PROOF, "ssh"),
])
def test_record_planned_scope(name, profile, query, parameters, result, transport):
    used = sources()
    token = engine._PLANNED_SOURCES.set((sources(), used))
    try:
        engine._record_planned_scope(profile, query, parameters, result, transport=transport)
        assert used == PINS[name]
    finally:
        engine._PLANNED_SOURCES.reset(token)


SUMMARY = ("'T1' 203.0.113.2:0  selectors(total,up): 1/1  rx(pkt,err): 1200/0  tx(pkt,err): 1180/0\n"
           "'T10' 203.0.113.4:0  selectors(total,up): 1/0  rx(pkt,err): 0/0  tx(pkt,err): 0/4\n")
ROUTES = """Codes: K - kernel, C - connected, S - static, R - RIP, B - BGP
       O - OSPF, IA - OSPF inter area

Routing table for VRF=0
S*      0.0.0.0/0 [10/0] via 192.0.2.1, wan1, [1/0]
S       198.51.100.0/25 [10/0] via T1 tunnel 203.0.113.2, [1/0]
                     [10/0] via 192.0.2.9, wan2, [1/0]
B       198.51.100.128/25 [200/0] via 203.0.113.66 (recursive via T1 tunnel 203.0.113.2), 00:03:06
C       192.0.2.0/24 is directly connected, wan1
"""
IKE = "ike.decrypt: 0\nike.parse: 0\nike.neg.fail: 0 0\nmem.fail: 0 0 0\n\n"
VPN_TEXT = {"system_status": STATUS_DISABLE, "ipsec_summary": SUMMARY, "routing_table": ROUTES, "ike_errors": IKE}
VPN_COMMANDS = {"system_status": "get system status", "ipsec_summary": "get vpn ipsec tunnel summary",
                "routing_table": "get router info routing-table all", "ike_errors": "diagnose vpn ike errors",
                "ike_gateway_detail": "diagnose vpn ike gateway list name T1",
                "ipsec_tunnel_detail": "diagnose vpn tunnel list name T1"}


def vpn(enabled, texts, tunnel="T1", platform="fortinet", inventory=None):
    sent = []

    def device(query, parameters):
        if query not in enabled:
            raise ScopeError("not enabled")
        sent.append(VPN_COMMANDS[query])
        return answer(texts[query])

    auth = SimpleNamespace(alias=ALIAS, ssh_platform=platform, enabled_queries=enabled, read_inventory=inventory or {})
    with patch.object(engine, "triage_vpn_read", lambda a, p, q, params: device(q, params)):
        return engine.triage_vpn.__wrapped__(auth, tunnel), sent


def test_triage_vpn_with_every_summary_query_enrolled():
    result, sent = vpn(tuple(VPN_TEXT), VPN_TEXT)
    assert {"result": strip(without_added_builds(result)), "sent": sent} == PINS["vpn_ok"]
    assert result["verdict"] == "no_fault_in_checked_data" and result["target"] == ALIAS


def test_triage_vpn_maps_a_query_outside_the_policy_to_a_missing_step():
    enabled = tuple(query for query in VPN_TEXT if query != "routing_table")
    result, sent = vpn(enabled, VPN_TEXT)
    assert {"result": strip(without_added_builds(result)), "sent": sent} == PINS["vpn_no_routes"]
    assert {"step": "routing_table", "reason": "permission_denied"} in result["missing"]


def test_triage_vpn_reads_the_enrolled_key_detail_of_the_named_tunnel():
    texts = dict(VPN_TEXT, ike_gateway_detail="", ipsec_tunnel_detail="")
    result, sent = vpn(tuple(VPN_COMMANDS), texts, inventory={"ipsec_tunnels": ("T1",)})
    assert {"result": strip(without_added_builds(result)), "sent": sent} == PINS["vpn_detail_refused"]


def health_plan(read, clock_):
    return {"ok": True, "answers": [brief(read("system_status")), brief(read("session_stats"))], "when": 1}


def test_triage_health_reports_each_read_and_the_policy_refusal(monkeypatch):
    reads = []

    def device(query):
        reads.append(query)
        if query != "system_status":
            raise ScopeError("x")
        return {"ok": True, "text": STATUS_DISABLE}

    monkeypatch.setattr(engine, "triage_health_read", lambda a, p, q: device(q))
    monkeypatch.setattr(triage_health, "run", health_plan)
    result = engine.triage_health.__wrapped__(SimpleNamespace(alias=ALIAS, ssh_platform="fortinet", read_inventory={}))
    assert {"result": result, "sent": ["get system status"]} == PINS["health_stub"]
    assert reads == ["system_status", "session_stats"]


def test_triage_routing_reads_with_parameters(monkeypatch):
    seen = []

    def device(query, parameters):
        seen.append((query, parameters))
        if query != "system_status":
            raise ScopeError("x")
        return {"ok": True, "text": STATUS_DISABLE}

    def plan(read, clock_, address, alias):
        return {"ok": True, "alias": alias, "answers": [
            brief(read("system_status", None)), brief(read("route_lookup", {"address": address})),
            brief(read("policy_lookup", None))]}

    monkeypatch.setattr(engine, "triage_health_read", lambda a, p, q, params: device(q, params))
    monkeypatch.setattr(triage_routing, "run", plan)
    auth = SimpleNamespace(alias=ALIAS, ssh_platform="fortinet", read_inventory={"addresses": ["192.0.2.5"]})
    result = engine.triage_routing.__wrapped__(auth, "192.0.2.5")
    assert {"result": result, "sent": ["get system status"]} == PINS["routing_stub"]
    assert seen == [("system_status", None), ("route_lookup", {"address": "192.0.2.5"}), ("policy_lookup", None)]


@pytest.mark.parametrize("name,enabled,evidence,match", [
    ("flow_stub", ("system_status",), False, False),
    ("flow_stub_policy_routes_ipv4", ("system_status", "policy_routes_ipv4"), True, False),
    ("flow_stub_policy_routes_ipv4_policy_route_match_ipv4",
     ("system_status", "policy_routes_ipv4", "policy_route_match_ipv4"), True, True),
])
def test_triage_flow_passes_the_enrolled_policy_route_queries_to_the_plan(monkeypatch, name, enabled, evidence, match):
    flow = {"src": "192.0.2.11", "dst": "203.0.113.88", "port": 443, "proto": "tcp", "source_port": 40000}

    def device(query, parameters):
        if query != "system_status":
            raise ScopeError("x")
        return {"ok": True, "text": STATUS_DISABLE}

    def plan(read, clock_, flow_, alias, read_sessions, policy_route_evidence=False, policy_route_match=False):
        return {"ok": True, "alias": alias, "flow": flow_, "evidence": policy_route_evidence, "match": policy_route_match,
                "answers": [brief(read("system_status", None)), brief(read("policy_lookup_ipv4", None)),
                            brief(read_sessions("LAN-test"))]}

    monkeypatch.setattr(engine, "triage_flow_read", lambda a, p, q, params: device(q, params))
    monkeypatch.setattr(triage_flow, "run", plan)
    auth = session_auth(recipes=())
    auth.alias, auth.ssh_platform, auth.enabled_queries = ALIAS, "fortinet", enabled
    result = engine.triage_flow.__wrapped__(auth, **flow)
    assert result == PINS[name]["result"] and (result["evidence"], result["match"]) == (evidence, match)


FLOW = {"src": "192.0.2.11", "dst": "203.0.113.88", "port": 443, "proto": "tcp", "source_port": 40000}
CAPTURE_MAX = 2_000_000
IDENTITY = ("FortiGate-80F", "8.0.2", "0251")


def session_auth(recipes=("sessions",), interfaces=("LAN-test",), queries=("system_status", "route_lookup")):
    def require(platform, query):
        if query not in queries:
            raise ScopeError("SSH query is not enabled for this target")

    return SimpleNamespace(require_ssh_query=require, fortios_output_standard_verified=True,
                           read_inventory={"diagnostic_recipes": tuple(recipes), "interfaces": tuple(interfaces)},
                           host_key_fingerprint="fp")


def completed(raw):
    return lambda *a, **k: (raw, False, IDENTITY, "root")


def raising(error):
    def run(*a, **k):
        raise error
    return run


@pytest.mark.parametrize("name,auth,flow,run", [
    ("not_enrolled_recipe", session_auth(recipes=()), FLOW, completed("x")),
    ("not_enrolled_interface", session_auth(interfaces=("wan1",)), FLOW, completed("x")),
    ("no_status", session_auth(queries=("route_lookup",)), FLOW, completed("x")),
    ("ok", session_auth(), FLOW, completed("session info: proto=6\ntotal session: 1\n")),
    ("ok_unknown_port", session_auth(), {**FLOW, "source_port": None}, completed("total session: 0")),
    ("ok_secret", session_auth(), FLOW, completed("banner " + SECRET + "\ntotal session: 0")),
    ("udp", session_auth(), {**FLOW, "proto": "udp"}, completed("total session: 0")),
    ("timeout", session_auth(), FLOW, lambda *a, **k: ("", True, None, "root")),
    ("truncated", session_auth(), FLOW, completed("x" * (CAPTURE_MAX + 1))),
    ("restore_unverified", session_auth(), FLOW, raising(diag.RestoreUnverified("x"))),
    ("scope_refused", session_auth(), FLOW, raising(diag.ScopeRefused("x"))),
    ("unsupported", session_auth(), FLOW, raising(diag.UnsupportedPlatform("x"))),
    ("device_error", session_auth(), FLOW, raising(ZeroDivisionError("x"))),
    ("transport_timeout", session_auth(), FLOW, raising(TimeoutError("t"))),
    ("transport_refused", session_auth(), FLOW, raising(ConnectionRefusedError("refused"))),
])
def test_flow_session_text(monkeypatch, name, auth, flow, run):
    from netops_core import target_lock
    calls = []

    def capture(shell, recipe, address, interface, count, timeout, vdom, **kwargs):
        calls.append([repr(recipe), repr(address), repr(interface), repr(count), repr(timeout), repr(vdom),
                      repr(sorted(kwargs))])
        return run(shell, recipe, address, interface, count, timeout, vdom, **kwargs)

    reader = SimpleNamespace(session=lambda platform: SimpleNamespace(max_transcript_bytes=1),
                             cleanup_shell=lambda platform: None)
    monkeypatch.setattr(target_lock, "target_lock", lambda fp: nullcontext())
    monkeypatch.setattr(engine, "_fortinet_operation", lambda auth: nullcontext(reader))
    monkeypatch.setattr(engine, "_FortiosDiagnosticShell", lambda session: session)
    monkeypatch.setattr(engine, "_redact_output", lambda text, auth: text.replace(SECRET, "<REDACTED>"))
    monkeypatch.setattr(engine, "_SSH_CAPTURE_MAX_BYTES", CAPTURE_MAX)
    patch_recipe(monkeypatch, "validate", lambda *a, **k: None)
    patch_recipe(monkeypatch, "run", capture)
    auth.alias, auth.host, auth.port = ALIAS, "example.invalid", 22
    result = engine._flow_session_text(auth, flow, "LAN-test")
    assert {"result": result, "run": calls} == PINS["session_" + name]


REST_DOCS = {
    "ok": {"status": "success", "http_method": "GET", "vdom": "root", "results": [{"name": "S1", "key": "s"}]},
    "dict_results": {"status": "success", "http_method": "GET", "vdom": "root", "results": {"a": 1}},
    "bad_status": {"status": "error", "http_method": "GET", "vdom": "root", "results": []},
    "bad_vdom": {"status": "success", "http_method": "GET", "vdom": "lan", "results": []},
    "bad_results": {"status": "success", "http_method": "GET", "vdom": "root", "results": "x"},
    "not_dict": ["x"],
}


class Budget:
    def remaining(self):
        return 12.5


@pytest.mark.parametrize("monitor", ["switch_status", "switch_health", "managed_ap", "ap_status"])
@pytest.mark.parametrize("name", sorted(REST_DOCS))
@pytest.mark.parametrize("variant", ["full", "no_token", "no_pin"])
def test_overview_rest_document(monkeypatch, monitor, name, variant):
    seen = []
    from support.wifi_plugin import plugin as ft_rest

    def get(services, path, budget_seconds=None):
        seen.append([path, budget_seconds])
        return REST_DOCS[name]

    monkeypatch.setattr(ft_rest, "get", get)
    monkeypatch.setattr(engine, "_overview_redact", lambda value, auth: {"redacted": value})
    auth = SimpleNamespace(alias=ALIAS, require_tcp_port=lambda port: port, fortios_rest_port=443,
                           fortios_rest_token=None if variant == "no_token" else "tok",
                           fortios_rest_certificate_sha256=None if variant == "no_pin" else "a" * 64)
    try:
        outcome = ["ok", engine._overview_rest_document(auth, monitor, Budget()), seen]
    except wifi_rest.RestError as error:
        outcome = [type(error).__name__, str(error), seen]
    assert outcome == PINS["rest_%s_%s_%s" % (monitor, name, variant)]


SPEC = SimpleNamespace(query="system_status", parameters={})
SSH_AUTH = SimpleNamespace(ssh_platform="fortinet", port=22, read_inventory={}, enabled_queries=("system_status",),
                           require_tcp_port=lambda port: port)


VERSION = "Version: FortiGate-60F v7.6.8,build3744,260115 (GA.M)\nVirtual domain configuration: "


@pytest.mark.parametrize("name,text", [
    ("ssh_status", VERSION + "disable\n"),
    ("ssh_status_multi", VERSION + "multiple\nCurrent virtual domain: lan\n"),
    ("ssh_status_secret", VERSION + "disable\n<REDACTED>\n"),
])
def test_overview_ssh_classifies_an_accepted_read(monkeypatch, name, text):
    monkeypatch.setattr(engine, "_ssh_read_state", lambda *args: ("fortinet", "get system status", None))
    monkeypatch.setattr(engine, "read_from_device", lambda *args: (0, text.replace("<REDACTED>", SECRET)))
    monkeypatch.setattr(engine, "_redact_output", lambda raw, auth: raw.replace(SECRET, "<REDACTED>"))
    assert engine._overview_ssh(SSH_AUTH, SPEC, {"scope": None}) == PINS[name]
    assert engine._TRIAGE_SCOPE.get() is None


@pytest.mark.parametrize("error", [triage_health.UnsupportedPlatform, engine.api.UnsupportedPlatform])
def test_triage_keeps_identity_refusal_from_either_runner(error):
    assert triage_health.UnsupportedPlatform is not engine.api.UnsupportedPlatform

    def refuse(read):
        raise error("config_platform_not_supported: unreadable identity")

    auth = SimpleNamespace(ssh_platform="fortinet", alias=ALIAS)
    result = engine._run_triage(auth, refuse, None, "triage_health")
    assert result["error_code"] == "config_platform_not_supported"
    assert result["failed_step"] == "system_status"
    assert result["verdict"] == "incomplete"


def test_scoped_admin_refused(monkeypatch):
    calls = []
    auth = SimpleNamespace(ssh_platform="fortinet", enabled_queries=("performance",), read_inventory={})
    monkeypatch.setattr(engine, "_ssh_read_state", lambda *args: ("fortinet", "get system performance status", None))
    monkeypatch.setattr(engine, "_global_context_read", lambda *args: calls.append("global"))
    monkeypatch.setattr(engine, "read_from_device", lambda *args: calls.append("direct"))
    holder = {"scope": {"vdom_mode": "multiple", "vdom": "lan"}, "vdom_admin": "lan"}
    token = engine._TRIAGE_SCOPE.set(holder)
    try:
        result = engine._triage_read(auth, "fortinet", "performance")
    finally:
        engine._TRIAGE_SCOPE.reset(token)
    assert result["error_code"] == "vdom_admin_global_scope_unavailable"
    assert result["vdom"] == "lan" and not result["ok"]
    assert calls == []
