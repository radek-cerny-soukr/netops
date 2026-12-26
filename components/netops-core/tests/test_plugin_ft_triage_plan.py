"""P/ft triage_plan: the FortiOS triage and network overview plans taken out of the Helper engine.

Expectations are pinned in fixtures/triage_plan_pins.json. Every value was taken from the 1.0.23 Helper engine run
on the same inputs (one-off parity run; nothing here imports the Helper). The role services the plans receive
(runner, vantage, shell, redaction, ...) are small stand-ins; the plan modules `run(...)` of health, routing and flow
are replaced by short plans that report the answers of their reads.
"""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from added_builds import without_added_builds

from netops_core.plugins.ft.read import fortios_diagnostics as diag
from netops_core.plugins.ft.read import fortios_vdom, triage_health as plugin_health
from netops_core.plugins.ft.read import triage_plan as tp
from netops_core.plugins.ft.read import wifi_rest

PINS = json.loads((Path(__file__).parent / "fixtures" / "triage_plan_pins.json").read_text())
SECRET = "wire-test-password"
ALIAS = "wire-test"
NOW = datetime(2026, 10, 31, 12, 0, 0, tzinfo=timezone.utc)
CLOCK_KEYS = {"started_at", "finished_at", "captured_at"}

STATUS_DISABLE = "Version: FortiGate-60F v7.6.8,build3744,260115 (GA.M)\nVirtual domain configuration: disable\n"
STATUS_MULTI = ("Version: FortiGate-60F v7.6.8,build3744,260115 (GA.M)\nVirtual domain configuration: multiple\n"
                "Current virtual domain: lan\n")
STATUS_MULTI_ONE = STATUS_MULTI + "Virtual domains status: 1 in NAT mode, 0 in TP mode\n"


class ScopeError(ValueError):
    """Stand-in of the role's PolicyScopeError."""


def strip(value):
    if isinstance(value, dict):
        return {key: strip(item) for key, item in value.items() if key not in CLOCK_KEYS}
    if isinstance(value, list):
        return [strip(item) for item in value]
    return value


def clock():
    return NOW


def sha(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


# --- stand-ins of the role services ---------------------------------------------------------------------------------

VANTAGE = {
    "triage_health": PINS["health_stub"]["result"]["vantage"],
    "triage_routing": PINS["routing_stub"]["result"]["vantage"],
    "triage_flow": PINS["flow_stub"]["result"]["vantage"],
    "triage_vpn": PINS["scoped_multi_not_enrolled"]["result"]["vantage"],
}
TRANSPORT_CODES = frozenset({"timeout", "connection_refused"})


def run_triage(run, read, tool, *, identity_query="system_status"):
    """The role's runner (H/engine._run_triage): keeps transport failures distinct from an unreadable identity."""
    failures = []

    def checked(query, *args):
        answer = read(query, *args)
        transport = answer.get("error_code") in TRANSPORT_CODES
        if not answer.get("ok") and (query == identity_query or transport or answer.get("error_code") == "ssh_unavailable"):
            failures.append({"step": query, "reason": answer.get("reason", "device_cli_error"),
                             "error_code": answer.get("error_code", answer.get("reason", "device_cli_error")),
                             **({"error": answer["error"]} if transport else {})})
        return answer

    try:
        result = run(checked)
    except plugin_health.UnsupportedPlatform as refused:
        if not failures:
            reason = str(refused).split(": ", 1)[-1]
            return {"ok": False, "target": ALIAS, "error_code": "config_platform_not_supported",
                    "failed_step": identity_query,
                    "error": "The triage was not run: " + reason + "; nothing past the identity read was read",
                    "missing": [{"step": identity_query, "reason": "unsupported"}], "verdict": "incomplete",
                    "vantage": VANTAGE[tool]}
        result = {"missing": failures, "verdict": "incomplete"}
    if failures:
        result.update(error_code=failures[0]["error_code"], failed_step=failures[0]["step"])
        if failures[0]["step"] == identity_query:
            result.update(ok=False, error=failures[0].get(
                "error", "Triage read failed; inspect missing steps and check SSH access, account permissions and target scope"))
    result.setdefault("vantage", VANTAGE[tool])
    return {"target": ALIAS, **result}


class Scope:
    """The triage scope variable of the role."""

    def __init__(self):
        self.holder = None

    def bind(self, holder):
        self.holder = holder
        return lambda: setattr(self, "holder", None)


def wiring(inventory=None):
    scope = Scope()
    return scope, dict(
        scope_error=ScopeError, steps=lambda tool: SimpleNamespace(read=lambda query: None),
        scoped=lambda tool, read, execute: tp.scoped_triage(
            ALIAS, inventory or {}, tool, read, execute, bind=scope.bind, vantage=lambda t: VANTAGE[t]),
        run_triage=lambda run, read, tool: run_triage(run, read, tool), clock=clock)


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
    scope = Scope()
    calls = []

    def read(query, *args):
        calls.append(query)
        return {"ok": ok, "text": status} if query == "system_status" else {"ok": True, "text": "x"}

    def execute(scoped):
        first = scoped("system_status")
        holder = scope.holder
        second = scoped("ipsec_summary")
        return {"ok": True, "first": first["ok"], "second": second["ok"], "scope": holder["scope"]}

    result = tp.scoped_triage(ALIAS, inventory, "triage_vpn", read, execute, bind=scope.bind,
                              vantage=lambda tool: VANTAGE[tool])
    assert {"result": result, "calls": calls} == PINS[name]
    assert scope.holder is None  # the binding is withdrawn on every exit


def test_scoped_triage_withdraws_the_binding_when_the_plan_fails():
    scope = Scope()

    def execute(scoped):
        raise KeyError("boom")

    with pytest.raises(KeyError):
        tp.scoped_triage(ALIAS, {}, "triage_vpn", lambda *a: {}, execute, bind=scope.bind, vantage=lambda t: {})
    assert scope.holder is None


# --- the FortiOS part of a triage read ---------------------------------------------------------------------------------

def test_scope_found_only_for_fortinet_reads_after_the_status():
    holder = {"scope": {"vdom_mode": "multiple", "vdom": "lan"}}
    assert tp.scope_found(holder, "fortinet", "ipsec_summary") == holder["scope"]
    assert tp.scope_found(holder, "fortinet", "system_status") is None
    assert tp.scope_found(holder, "fortiadc", "ipsec_summary") is None
    assert tp.scope_found(None, "fortinet", "ipsec_summary") is None


def test_vdom_admin_refusal_and_global_context_labels():
    found = {"vdom_mode": "multiple", "vdom": "lan"}
    refusal = tp.vdom_admin_refusal("fortinet", "interface_vlan_ids", found, True, "advice")
    assert refusal["ok"] is False and refusal["reason"] == fortios_vdom.VDOM_ADMIN_GLOBAL
    assert refusal["error"] == "advice" and refusal["context"] == fortios_vdom.GLOBAL_CONTEXT
    assert "context" not in tp.vdom_admin_refusal("fortinet", "interface_vlan_ids", found, False, "advice")
    assert tp.global_context_read(found, next(iter(fortios_vdom.GLOBAL_QUERIES)), False) is True
    assert tp.global_context_read(found, next(iter(fortios_vdom.GLOBAL_QUERIES)), True) is False
    assert tp.global_context_read(None, next(iter(fortios_vdom.GLOBAL_QUERIES)), False) is False


def test_admin_refused_needs_the_proof_of_the_same_vdom():
    found = {"vdom_mode": "multiple", "vdom": "lan"}
    query = next(iter(fortios_vdom.VDOM_ADMIN_REFUSED_QUERIES))
    assert tp.admin_refused({"vdom_admin": "lan"}, found, query, (), frozenset()) is True
    assert tp.admin_refused({"vdom_admin": "dmz"}, found, query, (), frozenset()) is False
    assert tp.admin_refused({}, found, query, (), frozenset()) is False
    assert tp.admin_refused({"vdom_admin": "lan"}, found, "ipsec_summary", ("show x",), frozenset({"show x"})) is True
    assert tp.admin_refused({"vdom_admin": "lan"}, found, "ipsec_summary", ("show y",), frozenset({"show x"})) is False
    assert tp.admin_refused({"vdom_admin": "root"}, {"vdom_mode": "disable", "vdom": "root"}, query, (),
                            frozenset()) is False


def test_context_read_branches():
    found = {"vdom_mode": "multiple", "vdom": "lan"}
    holder = {}
    assert tp.context_read(holder, found, True, "c", lambda: ["c"], False, (),
                           global_reader=lambda vdom: (0, "global " + vdom),
                           vdom_reader=lambda *a: pytest.fail("not scoped")) == (0, "global lan", None, (), False)
    seen = {}

    def vdom_reader(vdom, commands, extra):
        seen.update(vdom=vdom, commands=commands, extra=extra)
        return 0, "text", None, ("owners",)

    assert tp.context_read(holder, found, False, "c", lambda: ["a", "b"], True, ("m",),
                           global_reader=None, vdom_reader=vdom_reader) == (0, "text", None, ("owners",), True)
    assert seen == {"vdom": "lan", "commands": ("a", "b"), "extra": ("m",)}
    assert holder == {"vdom_admin": "lan"}  # no index: the login context of a per-VDOM administrator
    holder = {}
    assert tp.context_read(holder, found, False, "c", lambda: [], False, (), global_reader=None,
                           vdom_reader=lambda *a: (0, "t", 3, ()))[2:] == (3, (), True)
    assert holder == {}
    assert tp.context_read(holder, {"vdom_mode": "disable", "vdom": "root"}, False, "c", lambda: [], False, (),
                           global_reader=None, vdom_reader=None) is None
    assert tp.context_read(None, None, False, "c", lambda: [], False, (), global_reader=None, vdom_reader=None) is None


def test_refused_result_by_code():
    found = {"vdom_mode": "multiple", "vdom": "lan"}
    holder = {}
    refused = fortios_vdom.VdomRefused(fortios_vdom.VDOM_ADMIN_GLOBAL, found)
    out = tp.refused_result(refused, holder, found, "fortinet", "q", False)
    assert out["reason"] == fortios_vdom.VDOM_ADMIN_GLOBAL and holder == {"vdom_admin": "lan"}
    refused = fortios_vdom.VdomRefused("vdom_unverified", found)
    assert tp.refused_result(refused, None, found, "fortinet", "q", False) == {
        "ok": False, "platform": "fortinet", "query": "q", "reason": "vdom_unverified",
        "error_code": "vdom_context_unverified"}
    assert tp.refused_result(refused, None, found, "fortinet", "q", True)["error_code"] == "vdom_unverified"
    refused.code = "global_context_not_permitted"
    out = tp.refused_result(refused, None, found, "fortinet", "q", True)
    assert out["reason"] == "permission_denied" and out["detail"] == "global_context_not_permitted"
    assert out["context"] == fortios_vdom.GLOBAL_CONTEXT


def test_redact_ipsec_only_for_the_fortinet_key_queries():
    text = "ike gateway\n  encryption key: 0123abcd\n"
    assert tp.redact_ipsec("fortinet", "ipsec_summary", text) == text
    assert tp.redact_ipsec("fortiadc", "ike_gateway_detail", text) == text
    assert tp.redact_ipsec("fortinet", "ike_gateway_detail", "plain\n") == "plain\n"


IKE_KEYS = {"SK_ei": "0123456789abcdef0123456789abcdef-0123456789abcdef0123456789abcdef",
            "SK_er": "fedcba9876543210fedcba9876543210-fedcba9876543210fedcba9876543210",
            "SK_ai": "00112233445566778899aabbccddeeff-00112233445566778899aabbccddeeff",
            "SK_ar": "ffeeddccbbaa99887766554433221100-ffeeddccbbaa99887766554433221100"}
IKE_DETAIL = (
    "vd: root/0\nname: T1\nversion: 2\ninterface: wan1 4\naddr: 192.0.2.10:500 -> 203.0.113.2:500\n"
    "IKE SA: created 1/1  established 1/1  time 10/10/10 ms\n\n"
    "  id/spi: 12 0123456789abcdef/fedcba9876543210\n  direction: responder\n"
    "  status: established 3600-3600s ago = 10ms\n  proposal: aes256-sha256\n"
    + "".join(f"  {label}: {value}\n" for label, value in IKE_KEYS.items())
    + "  PPK: no\n  lifetime/rekey: 86400/82799\n")
ESP_KEYS = {"dec_esp": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "dec_ah": "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
            "enc_esp": "112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00",
            "enc_ah": "eeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100ff"}
ESP_DETAIL = (
    "name=T1 ver=2 serial=1 192.0.2.10:0->203.0.113.2:0 tun_id=203.0.113.2 dst_mtu=1500\n"
    "proxyid=T1 proto=0 sa=1 ref=2 serial=1\n  src: 0:0.0.0.0-255.255.255.255:0\n"
    "  SA:  ref=3 options=18227 type=00 soft=0 mtu=1438 expire=42899/0B replaywin=2048\n"
    "  life: type=01 bytes=0/0 timeout=43185/43200\n"
    f"  dec: spi=aabbccdd esp=aes key=32 {ESP_KEYS['dec_esp']}\n       ah=sha256 key=32 {ESP_KEYS['dec_ah']}\n"
    f"  enc: spi=ddccbbaa esp=aes key=32 {ESP_KEYS['enc_esp']}\n       ah=sha256 key=32 {ESP_KEYS['enc_ah']}\n")


def test_redact_ipsec_withholds_the_keys_of_both_detail_queries_and_keeps_the_rest():
    ike = tp.redact_ipsec("fortinet", "ike_gateway_detail", IKE_DETAIL)
    expected = IKE_DETAIL
    for label, value in IKE_KEYS.items():
        expected = expected.replace(f"{label}: {value}", f"{label}: <REDACTED>")
    assert ike == expected
    # the field names, the algorithms, the cookies and the addresses around the keys stay
    for kept in ("name: T1", "proposal: aes256-sha256", "id/spi: 12 0123456789abcdef/fedcba9876543210",
                 "addr: 192.0.2.10:500 -> 203.0.113.2:500", "SK_ei: <REDACTED>", "PPK: no"):
        assert kept in ike
    assert not any(value in ike for value in IKE_KEYS.values())
    esp = tp.redact_ipsec("fortinet", "ipsec_tunnel_detail", ESP_DETAIL)
    expected = ESP_DETAIL
    for value in ESP_KEYS.values():
        expected = expected.replace(value, "<REDACTED>")
    assert esp == expected
    for kept in ("esp=aes key=32 <REDACTED>", "ah=sha256 key=32 <REDACTED>", "spi=aabbccdd", "spi=ddccbbaa",
                 "proxyid=T1", "timeout=43185/43200", "192.0.2.10:0->203.0.113.2:0"):
        assert kept in esp
    assert not any(value in esp for value in ESP_KEYS.values())
    assert esp.count("<REDACTED>") == 4


def test_diagnose_refusal_needs_a_scoped_context():
    found = {"vdom_mode": "multiple", "vdom": "lan"}
    refused = "Unknown action 0"
    assert tp.diagnose_refusal("fortinet", "q", 1, "diagnose sys session list", refused, found, 2, False, False) is None
    out = tp.diagnose_refusal("fortinet", "q", 1, "diagnose sys session list", refused, found, 2, False, True)
    assert out["detail"] == "diagnose_not_permitted" and out["error_code"] == "permission_denied" and out["rc"] == 1
    assert "context" not in out
    out = tp.diagnose_refusal("fortinet", "q", 1, "diagnose sys session list", refused, found, None, True, False)
    assert out["context"] == fortios_vdom.GLOBAL_CONTEXT
    assert tp.diagnose_refusal("fortinet", "q", 1, "get x", "fine", found, 2, True, True) is None


@pytest.mark.parametrize("command, detail", [
    ("diagnose sys sdwan health-check", {"detail": "diagnose_not_permitted"}), ("get system performance status", {})])
def test_a_command_the_profile_denies_is_a_refusal_of_get_and_diagnose(command, detail):
    single = {"vdom_mode": "disable", "vdom": "root"}
    out = tp.diagnose_refusal("fortinet", "q", 1, command, "Unknown action 0", single, None, False, False)
    assert (out["reason"], out["error_code"]) == ("permission_denied", "permission_denied")
    assert {key: out[key] for key in ("detail",) if key in out} == detail
    # -61 is also the answer to a command the model or the build does not have: not classified
    for text in ("command parse error before 'x'\nCommand fail. Return code -61", "Command fail. Return code -61", "",
                 "8462: Unknown action 0\nCommand fail. Return code -1"):
        assert tp.diagnose_refusal("fortinet", "q", 1, command, text, single, None, False, False) is None
    multiple = {"vdom_mode": "multiple", "vdom": "lan"}
    assert tp.diagnose_refusal("fortinet", "q", 1, command, "Unknown action 0", multiple, None, False, False) is None


def test_vdom_owners_and_result_fields():
    assert tp.vdom_owners((), str, lambda text: False) is None
    assert tp.vdom_owners(("x",), str, lambda text: True) is None
    listing = 'config system interface\n    edit "port1"\n        set vdom "lan"\n    next\nend\n'
    assert tp.vdom_owners((listing,), str.strip, lambda text: False) == {"port1": "lan"}
    found = {"vdom_mode": "multiple", "vdom": "lan"}
    assert tp.vdom_result_fields(found, "q", 1, False, False, None) == {}
    fields = tp.vdom_result_fields(found, "q", 1, True, True, {"port1": "lan"})
    assert fields["interface_vdoms"] == {"port1": "lan"} and fields["context"] == fortios_vdom.GLOBAL_CONTEXT


# --- planned scope ----------------------------------------------------------------------------------------------------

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
    tp.record_planned_scope((sources(), used), profile, query, parameters, result, transport=transport)
    assert used == PINS[name]
    tp.record_planned_scope(None, profile, query, parameters, result, transport=transport)  # no plan: nothing to do


# --- triage_vpn -------------------------------------------------------------------------------------------------------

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

    scope, services = wiring(inventory)
    result = tp.triage_vpn_plan(ALIAS, platform, tunnel, tuple(enabled), inventory or {}, device_read=device, **services)
    return result, sent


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


def vpn_detail_run(tunnel, summary):
    """The plan over a role read that builds its command from the parameters it receives, like the role."""
    seen, sent = [], []
    texts = {**VPN_TEXT, "ipsec_summary": summary, "ike_gateway_detail": tp.redact_ipsec(
        "fortinet", "ike_gateway_detail", IKE_DETAIL.replace("name: T1", f"name: {tunnel}")),
        "ipsec_tunnel_detail": tp.redact_ipsec("fortinet", "ipsec_tunnel_detail", ESP_DETAIL.replace("name=T1", f"name={tunnel}"))}
    commands = {"ike_gateway_detail": "diagnose vpn ike gateway list name %s",
                "ipsec_tunnel_detail": "diagnose vpn tunnel list name %s"}

    def device(query, parameters):
        seen.append((query, parameters))
        sent.append(commands[query] % parameters["tunnel"] if query in commands else VPN_COMMANDS[query])
        return answer(texts[query])

    scope, services = wiring({"ipsec_tunnels": ("T1", "T10")})
    result = tp.triage_vpn_plan(ALIAS, "fortinet", tunnel, tuple(VPN_COMMANDS), {"ipsec_tunnels": ("T1", "T10")},
                                device_read=device, **services)
    return result, seen, sent


@pytest.mark.parametrize("tunnel", ["T1", "T10"])
def test_triage_vpn_detail_reads_carry_the_named_tunnel_and_no_key(tunnel):
    result, seen, sent = vpn_detail_run(tunnel, SUMMARY)
    # the summary reads take no parameters; only the two key-detail reads name the tunnel, the one asked for
    assert seen == [("system_status", None), ("ipsec_summary", None), ("routing_table", None), ("ike_errors", None),
                    ("ike_gateway_detail", {"tunnel": tunnel}), ("ipsec_tunnel_detail", {"tunnel": tunnel})]
    assert sent[-2:] == [f"diagnose vpn ike gateway list name {tunnel}", f"diagnose vpn tunnel list name {tunnel}"]
    dumped = json.dumps(result)
    assert not any(value in dumped for value in (*IKE_KEYS.values(), *ESP_KEYS.values()))
    assert result["target"] == ALIAS


def test_triage_vpn_refusals():
    with pytest.raises(ValueError) as refused:
        vpn(tuple(VPN_TEXT), VPN_TEXT, platform="fortiadc")
    assert str(refused.value) == PINS["vpn_platform"]
    with pytest.raises(ValueError) as refused:
        vpn(tuple(VPN_TEXT), VPN_TEXT, tunnel="T1;x")
    assert str(refused.value) == PINS["vpn_name"]
    with pytest.raises(ScopeError) as refused:  # key detail enrolled, tunnel not: the role's own exception type
        vpn(tuple(VPN_COMMANDS), VPN_TEXT)
    assert str(refused.value) == PINS["vpn_not_enrolled"]


# --- triage_health, triage_routing, triage_flow ----------------------------------------------------------------------------

def health_plan(read, clock_):
    return {"ok": True, "answers": [brief(read("system_status")), brief(read("session_stats"))], "when": 1}


def test_triage_health_reports_each_read_and_the_policy_refusal():
    reads = []

    def device(query):
        reads.append(query)
        if query != "system_status":
            raise ScopeError("x")
        return {"ok": True, "text": STATUS_DISABLE}

    scope, services = wiring()
    result = tp.triage_health(ALIAS, device_read=device, run=health_plan, **services)
    assert {"result": result, "sent": ["get system status"]} == PINS["health_stub"] and reads == [
        "system_status", "session_stats"]


def test_triage_health_keeps_an_unreadable_identity_as_the_failure():
    scope, services = wiring()
    device = lambda query: ({"ok": False, "reason": "device_cli_error"} if query == "system_status"
                            else (_ for _ in ()).throw(ScopeError("x")))
    assert tp.triage_health(ALIAS, device_read=device, run=health_plan, **services) == PINS["health_stub_failed"]


def test_triage_routing_reads_with_parameters():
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

    scope, services = wiring()
    result = tp.triage_routing(ALIAS, "192.0.2.5", device_read=device, run=plan, **services)
    assert {"result": result, "sent": ["get system status"]} == PINS["routing_stub"]
    assert seen == [("system_status", None), ("route_lookup", {"address": "192.0.2.5"}), ("policy_lookup", None)]


@pytest.mark.parametrize("name,enabled,evidence,match", [
    ("flow_stub", ("system_status",), False, False),
    ("flow_stub_policy_routes_ipv4", ("system_status", "policy_routes_ipv4"), True, False),
    ("flow_stub_policy_routes_ipv4_policy_route_match_ipv4",
     ("system_status", "policy_routes_ipv4", "policy_route_match_ipv4"), True, True),
])
def test_triage_flow_passes_the_enrolled_policy_route_queries_to_the_plan(name, enabled, evidence, match):
    flow = {"src": "192.0.2.11", "dst": "203.0.113.88", "port": 443, "proto": "tcp", "source_port": 40000}

    def device(query, parameters):
        if query != "system_status":
            raise ScopeError("x")
        return {"ok": True, "text": STATUS_DISABLE}

    def plan(read, clock_, flow_, alias, read_sessions, policy_route_evidence=False, policy_route_match=False):
        return {"ok": True, "alias": alias, "flow": flow_, "evidence": policy_route_evidence, "match": policy_route_match,
                "answers": [brief(read("system_status", None)), brief(read("policy_lookup_ipv4", None)),
                            brief(read_sessions("LAN-test"))]}

    scope, services = wiring()
    result = tp.triage_flow(ALIAS, None, enabled, device_read=device, scope_error=ScopeError,
                            run_triage=services["run_triage"], run=plan, clock=clock, flow=flow,
                            read_sessions=lambda interface: {"ok": False, "reason": "not_enrolled"})
    assert result == PINS[name]["result"] and (result["evidence"], result["match"]) == (evidence, match)


def test_triage_flow_refuses_an_interface_before_any_read():
    with pytest.raises(ValueError, match="interface applies to Cisco triage_flow"):
        tp.triage_flow(ALIAS, "wan1", (), device_read=None, scope_error=ScopeError, run_triage=None, run=None,
                       clock=clock, flow={}, read_sessions=None)


# --- flow_session_text -------------------------------------------------------------------------------------------------

FLOW = {"src": "192.0.2.11", "dst": "203.0.113.88", "port": 443, "proto": "tcp", "source_port": 40000}
CAPTURE_MAX = 2_000_000
TRANSPORT_TEXT = {"timeout": PINS["session_transport_timeout"]["result"]["error"],
                  "connection_refused": PINS["session_transport_refused"]["result"]["error"]}
IDENTITY = ("FortiGate-80F", "8.0.2", "0251")


def session_auth(recipes=("sessions",), interfaces=("LAN-test",), queries=("system_status", "route_lookup")):
    def require(platform, query):
        if query not in queries:
            raise ScopeError("SSH query is not enabled for this target")

    return SimpleNamespace(require_ssh_query=require, fortios_output_standard_verified=True,
                           read_inventory={"diagnostic_recipes": tuple(recipes), "interfaces": tuple(interfaces)},
                           host_key_fingerprint="fp")


def transport_cause(error):
    return {TimeoutError: "timeout", ConnectionRefusedError: "connection_refused"}.get(type(error))


def session_text(case, auth, flow, run):
    calls = []

    def diagnostics_run(shell, recipe, address, interface, count, timeout, vdom, **kwargs):
        calls.append([repr(recipe), repr(address), repr(interface), repr(count), repr(timeout), repr(vdom),
                      repr(sorted(kwargs))])
        return run(shell, recipe, address, interface, count, timeout, vdom, **kwargs)

    @contextmanager
    def operation():
        yield SimpleNamespace(session=lambda platform: SimpleNamespace(max_transcript_bytes=1),
                              cleanup_shell=lambda platform: None)

    visible = []
    result = tp.flow_session_text(
        flow, "LAN-test", auth, diagnostics=SimpleNamespace(validate=lambda *a, **k: None, run=diagnostics_run),
        scope_error=ScopeError, lock=lambda fingerprint: nullcontext(), operation=operation,
        shell=lambda session: session, transport_cause=transport_cause,
        transport_failure=lambda code: {"error_code": code, "error": TRANSPORT_TEXT[code]},
        redact_output=lambda text: text.replace(SECRET, "<REDACTED>"), capture_max=CAPTURE_MAX, digest=sha,
        record_visibility=visible.append)
    return result, calls, visible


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
def test_flow_session_text(name, auth, flow, run):
    result, calls, visible = session_text(name, auth, flow, run)
    expected = PINS["session_" + name]
    assert result == expected["result"]
    assert calls == expected["run"]
    assert (len(visible) == 1) == (result["ok"] is True)  # only an accepted capture is recorded for visibility


def test_flow_session_text_not_enrolled_inventory_and_refused_validation():
    auth = SimpleNamespace(require_ssh_query=lambda p, q: None, fortios_output_standard_verified=True,
                           read_inventory={}, host_key_fingerprint="fp")
    result, calls, _ = session_text("x", auth, FLOW, completed("x"))
    assert result == PINS["session_not_enrolled_inventory"]["result"] and calls == []

    def refuse(*a, **k):
        raise ValueError("a complete TCP or UDP tuple is required")

    out = tp.flow_session_text(FLOW, "LAN-test", session_auth(), diagnostics=SimpleNamespace(validate=refuse, run=None),
                               scope_error=ScopeError, lock=None, operation=None, shell=None, transport_cause=None,
                               transport_failure=None, redact_output=None, capture_max=0, digest=None,
                               record_visibility=None)
    assert out == {"ok": False, "reason": "permission_denied"}
    unverified = session_auth()
    unverified.fortios_output_standard_verified = False
    out = tp.flow_session_text(FLOW, "LAN-test", unverified, diagnostics=SimpleNamespace(validate=lambda *a, **k: None),
                               scope_error=ScopeError, lock=None, operation=None, shell=None, transport_cause=None,
                               transport_failure=None, redact_output=None, capture_max=0, digest=None,
                               record_visibility=None)
    assert out == {"ok": False, "reason": "permission_denied"}


# --- network overview --------------------------------------------------------------------------------------------------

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
    monkeypatch.setattr(wifi_rest, "get", lambda services, path, budget_seconds=None: (
        seen.append([path, budget_seconds]), REST_DOCS[name])[1])
    auth = SimpleNamespace(require_tcp_port=lambda port: port, fortios_rest_port=443,
                           fortios_rest_token=None if variant == "no_token" else "tok",
                           fortios_rest_certificate_sha256=None if variant == "no_pin" else "a" * 64)
    try:
        outcome = ["ok", tp.overview_rest_document(SimpleNamespace(auth=auth), monitor, Budget(),
                                                  redact=lambda value: {"redacted": value}), seen]
    except Exception as error:
        outcome = [type(error).__name__, str(error), seen]
    assert outcome == PINS["rest_%s_%s_%s" % (monitor, name, variant)]


def test_overview_rest_document_closed_port_is_the_roles_refusal():
    def closed(port):
        raise PermissionError("TCP port is outside the target egress allowlist")

    auth = SimpleNamespace(require_tcp_port=closed, fortios_rest_port=443, fortios_rest_token="t",
                           fortios_rest_certificate_sha256="a" * 64)
    with pytest.raises(PermissionError):
        tp.overview_rest_document(SimpleNamespace(auth=auth), "managed_ap", Budget(), redact=None)


def test_overview_transport_binds_and_withdraws_in_order():
    state = {"budget": None, "endpoint": None}
    events = []

    def binder(key):
        def bind(value):
            state[key] = value
            return lambda: state.__setitem__(key, None)
        return bind

    @contextmanager
    def operation():
        events.append(["enter", state["budget"], state["endpoint"]])
        try:
            yield "reader"
        finally:
            events.append(["leave", state["budget"], state["endpoint"]])

    try:
        with tp.overview_transport(operation, "B", bind_budget=binder("budget"), bind_endpoint=binder("endpoint")) as reader:
            events.append(["body", reader, state["budget"], state["endpoint"]])
            raise KeyError("boom")
    except KeyError:
        events.append(["raised", state["budget"], state["endpoint"]])
    assert events == PINS["transport"]


class Query:
    def __init__(self, empty_allowed=False):
        self.empty_allowed = empty_allowed


def overview_host(platform, device, triage, empty_allowed=False, sequence=False, scopes=None):
    def output_status(text, *, rc, profile, command, truncated):
        return "truncated" if truncated else "empty" if not text.strip() else "ok"

    return SimpleNamespace(
        ssh_read_state=lambda auth, p, query, parameters, inventory: (p, "get system status", None),
        read_queries={platform: {"system_status": Query(empty_allowed)}}, is_read_sequence=lambda p, q: sequence,
        render_read_sequence=lambda *a: ("x", ["get system status", "get system performance"], {}),
        read_from_device=lambda auth, p, command: device(command), output_status=output_status,
        capture_max=CAPTURE_MAX, cli_refused=lambda *a, **k: False,
        diagnose_refused=lambda part, text: text.startswith("Unknown action"),
        redact_output=lambda text, auth: text.replace(SECRET, "<REDACTED>"),
        triage_read=triage, bind_scope=(scopes if scopes is not None else Scope()).bind)


SPEC = SimpleNamespace(query="system_status", parameters={})
SSH_AUTH = SimpleNamespace(ssh_platform="fortinet", port=22, read_inventory={}, require_tcp_port=lambda port: port)


VERSION = "Version: FortiGate-60F v7.6.8,build3744,260115 (GA.M)\nVirtual domain configuration: "


def status_read(text):
    return {"ok": True, "platform": "fortinet", "query": "system_status", "rc": 0, "text": text,
            "total_bytes": len(text.encode()), "content_sha256": sha(text)}


@pytest.mark.parametrize("name,text", [
    ("ssh_status", VERSION + "disable\n"),
    ("ssh_status_multi", VERSION + "multiple\nCurrent virtual domain: lan\n"),
    ("ssh_status_secret", VERSION + "disable\n<REDACTED>\n"),
])
def test_overview_ssh_classifies_an_accepted_read(name, text):
    scopes = Scope()
    seen = []

    def triage(auth, platform, query, parameters, inventory):
        seen.append((platform, query, parameters, inventory, scopes.holder))
        return status_read(text)

    host = overview_host("fortinet", None, triage, scopes=scopes)
    assert tp.overview_ssh(SSH_AUTH, SPEC, {"scope": "S"}, host=host) == PINS[name]
    assert seen == [("fortinet", "system_status", {}, {}, {"scope": "S"})] and scopes.holder is None


def test_overview_ssh_adds_only_the_classification_to_the_read_of_the_role():
    """The answer of the role's triage read is written out here, not derived from the expected result."""
    text = "Version: FortiGate-60F v7.6.8,build3744,260115 (GA.M)\nVirtual domain configuration: disable\n"
    read = {"ok": True, "platform": "fortinet", "query": "system_status", "rc": 0, "text": text,
            "total_bytes": len(text.encode()), "content_sha256": sha(text)}
    seen = []

    def triage(*args):
        seen.append(args)
        return dict(read)

    host = overview_host("fortinet", None, triage)
    assert tp.overview_ssh(SSH_AUTH, SPEC, None, host=host) == {**read, "status": "ok"}
    assert seen == [(SSH_AUTH, "fortinet", "system_status", {}, {})]
    # an empty answer of a query that may be empty is "empty", an unexpected empty answer a failed read
    empty = {**read, "text": "", "total_bytes": 0, "content_sha256": sha("")}
    assert tp.overview_ssh(SSH_AUTH, SPEC, None, host=overview_host("fortinet", None, lambda *a: dict(empty), True)) == {
        **empty, "status": "empty"}
    assert tp.overview_ssh(SSH_AUTH, SPEC, None, host=overview_host("fortinet", None, lambda *a: dict(empty))) == {
        **empty, "ok": False, "reason": "empty"}
    # a failed read of the role is handed back untouched
    failed = {"ok": False, "platform": "fortinet", "query": "system_status", "rc": 1, "reason": "device_cli_error"}
    assert tp.overview_ssh(SSH_AUTH, SPEC, None, host=overview_host("fortinet", None, lambda *a: dict(failed))) == failed


def test_overview_ssh_fortiadc_sequence_redacts_every_command_before_joining():
    auth = SimpleNamespace(ssh_platform="fortiadc", port=22, read_inventory={}, require_tcp_port=lambda port: port)
    host = overview_host("fortiadc", lambda command: (0, f"{command}: {SECRET}\nrest\n"), None, sequence=True)
    calls = []
    redact = host.redact_output

    def record(text, account):
        calls.append((text, account))
        return redact(text, account)

    host.redact_output = record
    out = tp.overview_ssh(auth, SPEC, None, host=host)
    assert calls == [(f"get system status: {SECRET}\nrest\n", auth),
                     (f"get system performance: {SECRET}\nrest\n", auth)]
    assert out == {"ok": True, "rc": 0, "status": "ok",
                   "text": "get system status: <REDACTED>\nrest\n\nget system performance: <REDACTED>\nrest\n"}
    assert SECRET not in json.dumps(out)


def test_overview_ssh_refused_empty_and_oversized_reads():
    failed = {"ok": False, "platform": "fortinet", "query": "system_status"}
    triage = lambda *a: dict(failed, rc=1, reason="device_cli_error")
    assert tp.overview_ssh(SSH_AUTH, SPEC, None, host=overview_host("fortinet", None, triage)) == PINS["ssh_status_rc"]
    triage = lambda *a: dict(failed, rc=0, reason="truncated")
    assert tp.overview_ssh(SSH_AUTH, SPEC, None, host=overview_host("fortinet", None, triage)) == PINS["ssh_status_big"]
    triage = lambda *a: status_read("")
    assert tp.overview_ssh(SSH_AUTH, SPEC, None, host=overview_host("fortinet", None, triage)) == PINS["ssh_status_empty"]
    # a query that may answer empty is an empty answer, not a failure
    assert tp.overview_ssh(SSH_AUTH, SPEC, None, host=overview_host("fortinet", None, triage, empty_allowed=True)) == {
        **status_read(""), "status": "empty"}
    # text above the capture cap is classified by the status function
    big = status_read("x" * (CAPTURE_MAX + 1))
    out = tp.overview_ssh(SSH_AUTH, SPEC, None, host=overview_host("fortinet", None, lambda *a: big))
    assert out["ok"] is False and out["reason"] == "truncated"


def test_overview_ssh_closed_port_is_the_roles_refusal():
    def closed(port):
        raise PermissionError("TCP port is outside the target egress allowlist")

    auth = SimpleNamespace(ssh_platform="fortinet", port=22, read_inventory={}, require_tcp_port=closed)
    assert PINS["ssh_egress_refused"][1] == "TCP port is outside the target egress allowlist"
    with pytest.raises(PermissionError, match=PINS["ssh_egress_refused"][1]):
        tp.overview_ssh(auth, SPEC, None, host=overview_host("fortinet", None, None))


@pytest.mark.parametrize("name,device,expected", [
    ("ssh_adc_seq", lambda command: (0, "Version: FortiADC-VM v7.6.7,build0001\n" + command), PINS["ssh_adc_seq"]),
    ("ssh_adc_seq_rc", lambda command: (0, "Command fail. Return code -37"), PINS["ssh_adc_seq_rc"]),
    ("ssh_adc_seq_positive", lambda command: (0, "header\r\nCommand fail. Return code 12\r\n"), PINS["ssh_adc_seq_rc"]),
    ("ssh_adc_seq_denied", lambda command: (0, "Unknown action 0"), PINS["ssh_adc_seq_denied"]),
    ("ssh_adc_seq_empty", lambda command: (0, ""), PINS["ssh_adc_seq_empty"]),
])
def test_overview_ssh_fortiadc_sequence_reads_every_command(name, device, expected):
    auth = SimpleNamespace(ssh_platform="fortiadc", port=22, read_inventory={}, require_tcp_port=lambda port: port)
    host = overview_host("fortiadc", device, lambda *a: pytest.fail("the sequence is read command by command"),
                         sequence=True)
    assert tp.overview_ssh(auth, SPEC, None, host=host) == expected


def test_overview_ssh_fortiadc_sequence_reports_a_refused_command():
    auth = SimpleNamespace(ssh_platform="fortiadc", port=22, read_inventory={}, require_tcp_port=lambda port: port)
    host = overview_host("fortiadc", lambda command: (7, "Unknown action 0"), None, sequence=True)
    host.cli_refused = lambda platform, text, command=None: True
    assert tp.overview_ssh(auth, SPEC, None, host=host) == {"ok": False, "reason": "permission_denied", "rc": 7}
    host.diagnose_refused = lambda part, text: False
    assert tp.overview_ssh(auth, SPEC, None, host=host) == {"ok": False, "reason": "device_cli_error", "rc": 7}


def test_the_plan_module_takes_no_role_and_no_sibling_plugin_import():
    import ast
    tree = ast.parse(Path(tp.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            imported.add(("." * node.level) + (node.module or ""))
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
    assert imported <= {"__future__", ".", "..disclosure.sanitize_forti", "netops_core.read.sources", "netops_core.transport_read", "re"}, imported


@pytest.mark.parametrize("flow,selectors", [
    (FLOW, {"source_port": 40000}),
    ({**FLOW, "proto": "udp", "port": 53, "source_port": None}, {"any_source_port": True}),
])
def test_flow_session_text_hands_every_value_of_the_flow_to_the_recipe(flow, selectors):
    """The values of the arguments, not only their names (the callback is checked by what it does)."""
    received, cleaned = [], []

    def run(shell, recipe, address, interface, count, timeout, vdom, **kwargs):
        received.append((shell, recipe, address, interface, count, timeout, vdom, kwargs))
        kwargs["reconnect"]()
        return "raw", False, IDENTITY, "root"

    @contextmanager
    def operation():
        yield SimpleNamespace(session=lambda platform: SimpleNamespace(max_transcript_bytes=1),
                              cleanup_shell=cleaned.append)

    result = tp.flow_session_text(
        flow, "LAN-test", session_auth(), diagnostics=SimpleNamespace(validate=lambda *a, **k: None, run=run),
        scope_error=ScopeError, lock=lambda fingerprint: nullcontext(), operation=operation,
        shell=lambda session: "shell", transport_cause=transport_cause, transport_failure=None,
        redact_output=lambda text: text, capture_max=CAPTURE_MAX, digest=sha, record_visibility=lambda text: None)
    assert result == {"ok": True, "content_sha256": sha("raw"), "text": "raw"}
    (shell, recipe, address, interface, count, timeout, vdom, kwargs), = received
    assert (shell, recipe, address, interface, count, timeout, vdom) == (
        "shell", "sessions", flow["dst"], "LAN-test", 8, 5, None)
    reconnect = kwargs.pop("reconnect")
    assert kwargs == {"source_address": flow["src"], "destination_port": flow["port"],
                      "protocol": {"tcp": 6, "udp": 17}[flow["proto"]], **selectors}
    assert cleaned == ["fortinet"] and callable(reconnect)
