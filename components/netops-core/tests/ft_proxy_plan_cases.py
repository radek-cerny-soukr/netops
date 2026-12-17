"""Inputs of the proxy planning of FortiOS targets (P/ft `proxy_plan`) and the new-side runners.

The cases are plain data. `fixtures/ft_proxy_plan.json` pins the result that the original role code
(`Proxy._overview_cost`, `_planned_rest_token`, `_planned_target`, `_target_scope_payload` of Helper 1.0.23)
produced for each of them with the same stubs; the test never recomputes the expectation.
The one-off parity run that created the fixture drives the original with the same `World` stubs.
"""
from __future__ import annotations

from copy import deepcopy
from types import SimpleNamespace

from netops_core import api, tools
from netops_core.plugins.ft.read import fortios_vdom, proxy_plan, wifi_rest
from netops_core.read import sources as k_sources

PRIVATE_ARGUMENTS = frozenset({"auth_context", "redaction_context", "overview_plan"})
REST_TOOLS = {"switch_status": "fortiswitch_overview", "managed_ap": "wifi_aps_live"}
SNMP_KIND = "snmpv3-authpriv"
READ_COSTS = {"system_status": 1, "interface_status": 2, "route_table": 3, "bgp_summary": 1, "wide": 9}
MEMBERSHIP = sorted(fortios_vdom.MEMBERSHIP_READS)[0]
READ_COSTS[MEMBERSHIP] = 2
TOKEN = "abcdefgh12345678"


class Refusal(api.PolicyScopeError):
    """The refusal of the stubbed role policy."""


class Section:
    def __init__(self, **values):
        self.platform = values.pop("platform", "fortinet")
        self.__dict__.update({
            "enabled_queries": ("system_status", "interface_status", MEMBERSHIP, "interface_vlan_ids"),
            "read_inventory": {}, "device_types": (), "egress": {"tcp_ports": [22], "tcp_port_ranges": []},
            "rate_limit": {"requests": 30, "window_seconds": 60}, "fortios_output_standard_verified": True,
            "fortios_rest_certificate_sha256": "ab" * 32, "fortios_rest_credential": None,
            "tls_ca_certificate": None, "account_role": "read", "role_boundary": None, "legacy_ssh": False,
            "sftp_roots": ("/a", "/b"), "fortios_rest_port": 8443, "snmp_credential": None,
            "configuration_limits": SimpleNamespace(as_dict=lambda: {"pages": 4}),
        })
        self.__dict__.update(values)

    def catalog_platform(self):
        return self.platform


def make_section(case):
    return Section(**deepcopy(case.get("section", {})))


def entry(case):
    return SimpleNamespace(name="fw1", port=case.get("port", 22), legacy_ssh=case.get("legacy_ssh", False),
                           helper={"inventory_groups": case["groups"]} if case.get("groups") else {})


class Credential:
    def __init__(self, kind, value, error=None):
        self.kind, self._value, self._error = kind, value, error

    def use(self):
        if self._error:
            raise {"OSError": OSError, "ValueError": ValueError}[self._error]("withheld")
        return self._value


def credentials(case):
    return {name: Credential(**spec) for name, spec in case.get("credentials", {}).items()}


class World:
    """The stubs of what the role owns. `refusal` is the class that the stubbed policy raises."""

    def __init__(self, case, refusal):
        self.case, self.refusal, self.calls = case, refusal, []

    def authorize(self, tool, arguments, entry, section, *, table_source=False):
        self.calls.append(["authorize", tool, deepcopy(arguments), table_source])
        key = f"{tool}:{arguments.get('query')}" if tool == "ssh_read" else tool
        if key in self.case.get("refuse", ()):
            raise self.refusal()

    def port_allowed(self, port, egress, protocol):
        self.calls.append(["port_allowed", port, protocol])
        return self.case.get("port_ok", True)

    def read_cost(self, platform, query, parameters, inventory):
        self.calls.append(["read_cost", platform, query, dict(parameters)])
        if query not in READ_COSTS:
            raise ValueError("overview slots require enrolled inventory values")
        return READ_COSTS[query]

    def planner(self, tool, plan_error):
        def plan(scope, public):
            self.calls.append(["plan", tool, [scope.platform, list(scope.enabled_queries), scope.https_enrolled],
                               deepcopy(public)])
            error = self.case.get("planner_error")
            if error == "argument":
                raise plan_error("kind", "kind must be one of the enrolled kinds")
            if error == "boom":
                raise RuntimeError("planner failed")
            return deepcopy(self.case.get("specs", []))
        return plan

    def step_arguments(self, spec, entry, platform):
        self.calls.append(["step_arguments", spec.get("id") if isinstance(spec, dict) else None, platform])
        planned = self.case["step_args"][spec["id"]]
        if isinstance(planned, str):
            raise {"ValueError": ValueError, "KeyError": KeyError, "TypeError": TypeError}[planned]("refused")
        return planned[0], deepcopy(planned[1])

    def step_sources(self, scope, tool, arguments):
        self.calls.append(["step_sources", tool, deepcopy(arguments)])
        planned = self.case["sources"].get(tool + ":" + str(arguments.get("query") or arguments.get("table")))
        if planned is None:
            raise ValueError("unsupported planned source")
        return deepcopy(planned)

    def identity_query(self, platform):
        return self.case.get("identity")

    def commands(self, source, inventory):
        self.calls.append(["commands", source["query"]])
        return self.case["commands"][source["query"]]

    def command_cap(self, tool, platform):
        return self.case.get("cap", 30)

    def scope_value(self, platform, enabled, inventory, device_types, https):
        return SimpleNamespace(platform=platform, enabled_queries=enabled, read_inventory=inventory,
                               device_types=device_types, https_enrolled=https)

    def target_credential(self, item):
        if self.case.get("credential_failed"):
            item["reason"] = "auth_failed"
            return None
        return "credential"

    def auth_context(self, token):
        return f"context:{token}"

    def session_secrets(self):
        return ("secret-1",)


def outcome(call):
    try:
        return {"value": call()}
    except api.PolicyScopeError:
        return {"error": "policy_scope"}
    except proxy_plan.RestTokenUnavailable:
        return {"error": "rest_unavailable"}
    except tools.PlanArgumentError as error:
        return {"error": "plan_argument", "field": error.field, "hint": error.hint}
    except (ValueError, KeyError, TypeError) as error:
        return {"error": type(error).__name__}


def spec(transport="ssh", query="system_status", cost=1, parameters=None):
    return {"transport": transport, "query": query, "cost": cost, "parameters": parameters or {}}


VDOMS = {"diagnostic_vdoms": ("root", "dmz")}

OVERVIEW_CASES = [
    {"name": "ssh-status-vdoms", "spec": spec(), "section": {"read_inventory": VDOMS}},
    {"name": "ssh-membership-vdoms", "spec": spec(query="interface_status", cost=1),
     "section": {"read_inventory": VDOMS}},
    {"name": "ssh-membership-read-vdoms", "spec": spec(query=MEMBERSHIP, cost=1),
     "section": {"read_inventory": VDOMS}},
    {"name": "ssh-membership-read-disabled", "spec": spec(query=MEMBERSHIP, cost=1),
     "section": {"read_inventory": VDOMS, "enabled_queries": ("system_status",)}},
    {"name": "ssh-no-vdoms", "spec": spec(query="route_table", cost=1), "section": {}},
    {"name": "ssh-declared-cost-wins", "spec": spec(query="bgp_summary", cost=6), "section": {}},
    {"name": "ssh-parameters", "spec": spec(query="route_table", parameters={"vrf": "red"}), "section": {}},
    {"name": "ssh-other-platform", "spec": spec(query="route_table", cost=1),
     "section": {"platform": "cisco_ios", "read_inventory": VDOMS, "fortios_output_standard_verified": False}},
    {"name": "ssh-output-not-verified", "spec": spec(), "section": {"fortios_output_standard_verified": False}},
    {"name": "ssh-port-refused", "spec": spec(), "section": {}, "port_ok": False},
    {"name": "ssh-policy-refused", "spec": spec(), "section": {}, "refuse": ["ssh_read:system_status"]},
    {"name": "ssh-unknown-slot", "spec": spec(query="wide_unknown"), "section": {}},
    {"name": "https-ok", "spec": spec("https", "switch_status", 4), "section": {}, "token": TOKEN},
    {"name": "https-no-token", "spec": spec("https", "switch_status", 4), "section": {}, "token": None},
    {"name": "https-no-certificate", "spec": spec("https", "managed_ap", 2),
     "section": {"fortios_rest_certificate_sha256": None}, "token": TOKEN},
    {"name": "https-refused", "spec": spec("https", "managed_ap", 2), "section": {}, "token": TOKEN,
     "refuse": ["wifi_aps_live"]},
    {"name": "https-unknown-query", "spec": spec("https", "missing", 2), "section": {}, "token": TOKEN},
]

TOKEN_CASES = [
    {"name": "no-credential", "section": {}},
    {"name": "api-token", "section": {"fortios_rest_credential": "rest"},
     "credentials": {"rest": {"kind": "api-token", "value": TOKEN}}},
    {"name": "other-kind", "section": {"fortios_rest_credential": "rest"},
     "credentials": {"rest": {"kind": "password", "value": TOKEN}}},
    {"name": "invalid-token", "section": {"fortios_rest_credential": "rest"},
     "credentials": {"rest": {"kind": "api-token", "value": "short"}}},
    {"name": "unreadable", "section": {"fortios_rest_credential": "rest"},
     "credentials": {"rest": {"kind": "api-token", "value": TOKEN, "error": "OSError"}}},
    {"name": "refused-value", "section": {"fortios_rest_credential": "rest"},
     "credentials": {"rest": {"kind": "api-token", "value": TOKEN, "error": "ValueError"}}},
]

PAYLOAD_CASES = [
    {"name": "plain", "section": {}, "snmp_v3": False},
    {"name": "boundary-snmp-groups", "section": {"role_boundary": "audit", "snmp_credential": "snmp",
                                                 "fortios_rest_credential": "rest",
                                                 "read_inventory": {"switches": ["S1", "S2"]}},
     "snmp_v3": True, "groups": ["lab", "edge"]},
    {"name": "snmp-wrong-kind", "section": {"snmp_credential": "snmp", "legacy_ssh": True}, "snmp_v3": False},
    # the legacy SSH flag is the one of the enrolled entry
    {"name": "legacy-ssh-entry", "section": {}, "snmp_v3": False, "legacy_ssh": True},
]

CPLAN = {"id": "cap", "tool": "ssh_read", "arguments": {"platform": "fortinet", "query": "system_status"}}
CTABLE = {"id": "tab", "tool": "switch_read", "arguments": {"table": "interface"}}
CREST = {"id": "rest", "tool": "wifi_clients", "arguments": {}}
STATUS = k_sources.source("fortinet", "system_status")
ROUTE = k_sources.source("fortinet", "route_table")
MEMBER = k_sources.source("fortinet", MEMBERSHIP)
REST_SOURCES = [k_sources.source("fortinet", q, transport="https") for q in ("client", "managed_ap")]
CMEMBER = {"id": "member", "tool": "ssh_read", "arguments": {"platform": "fortinet", "query": MEMBERSHIP}}
STEP_ARGS = {
    "member": ["ssh_read", {"target": "fw1", "platform": "fortinet", "query": MEMBERSHIP}],
    "cap": ["ssh_read", {"target": "fw1", "platform": "fortinet", "query": "system_status"}],
    "tab": ["switch_read", {"target": "fw1", "table": "interface"}],
    "rest": ["wifi_clients", {"target": "fw1"}],
}
SOURCES = {f"ssh_read:{MEMBERSHIP}": [MEMBER], "ssh_read:system_status": [STATUS], "switch_read:interface": [ROUTE, MEMBER],
           "wifi_clients:None": REST_SOURCES}
COMMANDS = {"interface_vlan_ids": 1, "system_status": 1, "route_table": 2, MEMBERSHIP: 1, "client": 1, "managed_ap": 1}


def target_case(name, **values):
    base = {"name": name, "tool": "history_capture", "args": {"targets": ["fw1"], "auth_context": "private"},
            "section": {"read_inventory": {}}, "specs": [CPLAN], "step_args": STEP_ARGS, "sources": SOURCES,
            "commands": COMMANDS, "identity": "system_status", "cap": 30}
    base.update(values)
    return base


TARGET_CASES = [
    target_case("single-read"),
    target_case("single-read-vdoms", section={"read_inventory": VDOMS}),
    target_case("membership-read-vdoms", specs=[CMEMBER], section={"read_inventory": VDOMS}),
    target_case("membership-read-vdoms-disabled", specs=[CMEMBER],
                section={"read_inventory": VDOMS, "enabled_queries": ("system_status",)}),
    target_case("membership-read-no-vdoms", specs=[CMEMBER]),
    target_case("table-joins", specs=[CTABLE], section={"read_inventory": VDOMS}),
    target_case("table-joins-no-identity", specs=[CTABLE], identity=None),
    target_case("table-joins-store", tool="history_changes", specs=[CTABLE]),
    target_case("rest-clients", specs=[CREST], section={"fortios_rest_credential": "rest"},
                credentials={"rest": {"kind": "api-token", "value": TOKEN}}),
    target_case("rest-clients-no-https", specs=[CREST]),
    target_case("rest-clients-other-platform", specs=[CREST], section={"platform": "cisco_ios",
                "fortios_rest_credential": "rest"}, credentials={"rest": {"kind": "api-token", "value": TOKEN}}),
    target_case("rest-clients-ca", specs=[CREST], section={"fortios_rest_credential": "rest",
                "fortios_rest_certificate_sha256": None, "tls_ca_certificate": "ca"},
                credentials={"rest": {"kind": "api-token", "value": TOKEN}}),
    target_case("source-limit", cap=1, specs=[CTABLE]),
    target_case("rate-limit-smaller", section={"rate_limit": {"requests": 1, "window_seconds": 60}}, specs=[CTABLE]),
    target_case("store-reserves-nothing", tool="history_changes", cap=1, specs=[CTABLE]),
    target_case("policy-refused", refuse=["ssh_read:system_status"]),
    target_case("step-refused", specs=[CTABLE], refuse=["switch_read"]),
    target_case("port-refused", port_ok=False),
    target_case("output-not-verified", section={"fortios_output_standard_verified": False}),
    target_case("no-sources", specs=[CPLAN], sources={"ssh_read:system_status": []}),
    target_case("source-error", specs=[CPLAN], sources={}),
    target_case("commands-missing", commands={}),
    target_case("step-argument-error", specs=[CPLAN], step_args={"cap": "ValueError"}),
    target_case("step-key-error", specs=[CPLAN], step_args={"cap": "KeyError"}),
    target_case("repeated-read", specs=[CPLAN, CPLAN]),
    target_case("two-reads", specs=[CPLAN, CTABLE]),
    target_case("no-specs", specs=[]),
    target_case("planner-argument", planner_error="argument"),
    target_case("planner-failure", planner_error="boom"),
    target_case("credential-failed", credential_failed=True),
    target_case("switch-serial-filter", args={"targets": ["fw1"], "managed_switches": ["S1"]},
                specs=[{"id": "m1", "tool": "switch_read", "arguments": {"table": "interface",
                                                                         "managed_switch": "S1"}},
                       {"id": "m2", "tool": "switch_read", "arguments": {"table": "interface",
                                                                         "managed_switch": "S2"}},
                       {"id": "m3", "tool": "switch_read", "arguments": {"table": "interface"}}],
                step_args={"m1": ["switch_read", {"target": "fw1", "table": "interface", "managed_switch": "S1"}],
                           "m2": ["switch_read", {"target": "fw1", "table": "interface", "managed_switch": "S2"}],
                           "m3": ["switch_read", {"target": "fw1", "table": "interface"}]}),
    target_case("switch-serial-local-only", args={"targets": ["fw1"], "managed_switches": []},
                specs=[{"id": "m1", "tool": "switch_read", "arguments": {"table": "interface",
                                                                         "managed_switch": "S1"}},
                       {"id": "m3", "tool": "switch_read", "arguments": {"table": "interface"}}],
                step_args={"m1": ["switch_read", {"target": "fw1", "table": "interface", "managed_switch": "S1"}],
                           "m3": ["switch_read", {"target": "fw1", "table": "interface"}]}),
]

SELECTOR_CASES = [
    {"name": "mac", "kind": "mac", "value": "aa:bb:cc:dd:ee:ff"},
    {"name": "hostname", "kind": "hostname", "value": "host1"},
    {"name": "ipv4", "kind": "ip", "value": "192.0.2.7"},
    {"name": "ipv6", "kind": "ip", "value": "2001:db8::7"},
    {"name": "other", "kind": "serial", "value": "S1"},
]


def run_overview(case):
    world = World(case, Refusal)
    section = make_section(case)
    cost = outcome(lambda: proxy_plan.overview_cost(
        SimpleNamespace(**case["spec"]), entry(case), section, case.get("token"),
        authorize=world.authorize, port_allowed=world.port_allowed, rest_tools=REST_TOOLS,
        read_cost=world.read_cost))
    return {**cost, "calls": world.calls}


def run_token(case):
    creds = credentials(case)
    return outcome(lambda: proxy_plan.planned_rest_token(
        make_section(case), credential=lambda name: creds[name], checked_token=wifi_rest.checked_token))


def run_payload(case):
    section = make_section(case)
    return outcome(lambda: proxy_plan.target_scope_payload(
        "fw1", entry(case), section, snmp_v3=case["snmp_v3"],
        rate_status=lambda triage: {"limit": dict(section.rate_limit), "triage": triage},
        inventory_groups=frozenset(case["groups"]) if case.get("groups") else frozenset()))


class RoleRefusal(Exception):
    """A refusal class of the role that is neither a ValueError nor a PolicyScopeError: only `refusals` names it."""


def run_target(case):
    world = World(case, RoleRefusal)
    section = make_section(case)
    item = {"steps": []}
    creds = credentials(case)

    def call():
        if world.target_credential(item) is None:
            return [[], []]
        services = proxy_plan.PlanServices(
            refusals=(RoleRefusal,), authorize=world.authorize, port_allowed=world.port_allowed,
            scope=world.scope_value, planner=lambda tool: world.planner(tool, tools.PlanArgumentError),
            step_arguments=world.step_arguments, step_sources=world.step_sources,
            identity_query=world.identity_query, source=k_sources.source, commands=world.commands,
            command_cap=world.command_cap, credential=lambda name: creds[name],
            checked_token=wifi_rest.checked_token, auth_context=world.auth_context,
            session_secrets=world.session_secrets)
        costs, secrets = proxy_plan.planned_target(
            case["tool"], item, entry(case), section, deepcopy(case["args"]), PRIVATE_ARGUMENTS, services)
        return [list(costs), list(secrets)]

    return {**outcome(call), "item": item, "calls": world.calls}
