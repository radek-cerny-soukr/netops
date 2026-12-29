"""The Cisco flows of the Helper in the plugin: isolated load, passed services and native module identity.

The modules of the plugin that are not present yet are replaced only in the processes of this file."""

import subprocess
import sys

import pytest

LAYER = "netops_core.plugins.cs.read."
NAMES = {
    "config": "stored_firmware_fields",
    "config_rules": "ADAPTER_PROFILES CLI_CONFIG_READ COMPARISON_VIEW ENROLLED_PLATFORM PLATFORMS STARTUP_COMPARISON"
                    " firmware_record_valid version_module",
    "engine": "_IOS_EXEC_PROMPT _IOS_LOGIN_PROMPT_QUIET_SECONDS _IOS_PROBES _IOS_SECURITY_QUERIES _IOS_XE_INVALID_PROBE"
              " _IOS_XE_PING_SENT _IOS_XE_PING_TOTAL _IOS_XE_TRACE_HOP _NXOS_LINK_READS _NXOS_PROBES _NxosTraceTimeout"
              " _adapter_platform _c9800_triage_read _cisco_runbook _ios_capture _ios_capture_consumer _ios_config_read"
              " _ios_family_adapter _ios_family_redactor _ios_identity _ios_ports_read _ios_probe_prompt"
              " _ios_probe_result _ios_routing_read _ios_security_firmware _ios_xe_ping _ios_xe_port_firmware"
              " _ios_xe_probe_result _ios_xe_trace _nxos_firmware _nxos_ports_read _nxos_probe_complete"
              " _startup_live_diff triage_nxos_path vpc_compare",
    "locate": "client_reader port_reader",
    "page": "EMPTY_RECORDS_PLATFORMS PLATFORMS cache_labels capture_state firmware mask masked_log masked_text prepare"
            " probe_result query_flags reply_state structured text_state vendor_secrets",
    "policy": "LOG_WINDOW_LIMITS prompt_allowed refuse_reserved render required_log_filters reviewed_command"
              " reviewed_log_filters reviewed_show validate_slot",
    "proxy": "AP_PORT_PROFILES CONFIG_PLATFORMS STARTUP_DIFF_READS TRIAGE_IDENTITY TRIAGE_PORT_KINDS"
             " WIFI_TRIAGE_PROFILES authorize_account authorize_nxos_tool authorize_port_errors authorize_query"
             " authorize_reset_reason authorize_runbook authorize_wifi_triage check_nxos_log_window check_xe_log_window"
             " config_adapter projects_sections rate_cost refuse_missing_port refuse_table_selector switch_read_cost"
             " table_candidates validate_arguments",
    "slots": "_CISCO_CANONICALIZERS _canonical_cisco_ios_interface _canonical_cisco_nxos_interface"
             " _canonical_cisco_xe_interface _canonical_cisco_xe_physical",
    "tables": "PLATFORMS STEPS firmware join_early join_late mark_scope narrow raw_text row_filters",
    "transport": "CAPTURE_PLATFORMS STDERR_PLATFORMS _CISCO_AUTOCOMMAND_REFUSAL banner_stderr cli_refused exec_options"
                 " keep_identity log_clock prompt_read require_log_clock trace_output unexpected_stderr",
    "triage": "CLASSIFIED_OUTPUT DIAGNOSTICS PLATFORMS health_profile routing_runbook triage_flow triage_port"
              " triage_wifi vantage_name",
}

STEMS = tuple(NAMES)

# The start of each process: roles and other families cannot be imported. `dependency` takes the module of the plugin,
# or a stand-in when its file is not there yet, and sets the names that the check watches.
ISOLATED = """
import sys
from importlib.util import find_spec
from types import ModuleType, SimpleNamespace as Box

class Closed:
    def find_spec(self, name, path=None, target=None):
        top = name.split(".")
        if top[0] in ("netops_helper", "netops_auditor", "netops_admin"):
            raise AssertionError("a role was imported: " + name)
        if top[:2] == ["netops_core", "plugins"] and len(top) > 2 and top[2] != "cs":
            raise AssertionError("another family was imported: " + name)

sys.meta_path.insert(0, Closed())
from netops_core import registry
from netops_core.api import Family

ROOT = "netops_core.plugins.cs."

def read(name):
    return registry.layer(Family.CISCO, "read." + name)

def dependency(name, **values):
    full = ROOT + name
    if full not in sys.modules and find_spec(full) is None:
        sys.modules[full] = ModuleType(full)
        parent, _, last = full.rpartition(".")
        setattr(__import__(parent, fromlist=["_"]), last, sys.modules[full])
    module = __import__(full, fromlist=["_"])
    for key, value in values.items():
        setattr(module, key, value)
    return module

def refused(error, call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except error as found:
        return str(found)
    raise AssertionError("not refused")

class Calls(list):
    def to(self, name, result=None):
        def call(*args, **kwargs):
            self.append((name, args, kwargs))
            return result
        return call

calls = Calls()
CATALOG = dict(
    IOS_SECURITY_QUERIES={"port_security": 1}, XE_SECURITY_QUERIES={"xe_security": 1},
    IOS_XE_PORT_QUERIES={"power_inline_detail": 1}, IOS_XE_PROBE_QUERIES={"ping": "probe"},
    NXOS_OPERATIONAL_QUERIES={"log_history": "log", "clock": 1}, NXOS_FORWARDING_QUERIES={"forwarding": 1},
    NXOS_MANAGEMENT_QUERIES={"radius_statistics"}, NXOS_QOS_HARDWARE_QUERIES={"qos_hardware": 1},
    NXOS_OVERLAY_QUERIES={"overlay": 1}, IOS_QOS_NAT_VPN_QUERIES={"ikev2_sa": 1}, IOS_MANAGEMENT_QUERIES={"snmp_hosts"},
    IOS_ADMIN_READS={"ios_admin"}, IOS_XE_ADMIN_READS={"xe_admin"}, XE_LOG_HISTORY="xe_history",
    XE_LOG_COMMAND="show history", NXOS_LOG_HISTORY="log_history",
    xe_log_window=calls.to("xe_window"), nxos_log_window=calls.to("nxos_window"))
"""


def isolated(script):
    subprocess.run([sys.executable, "-B", "-c", ISOLATED + script], check=True, timeout=120)


def test_isolated_load_and_names():
    isolated(f"""
names = { {stem: text.split() for stem, text in NAMES.items()} !r}
assert sum(map(len, names.values())) == 128
for stem in names:
    read("family_cisco_" + stem)
present = set(name for name in sys.modules if name.startswith(ROOT))
# Loading a flow loads no catalogue and no parser: their modules load at the first call.
assert not {{ROOT + "read." + name for name in ("query_catalog.cisco", "hdiag", "hcfg", "tables", "fhrp")}} & present
dependency("read.query_catalog.cisco", **CATALOG)
dependency("read.hdiag", triage_routing__CISCO_RUNBOOK_TESTED={{"cisco_ios": 1, "cisco_xe": 1}})
for stem, wanted in names.items():
    module = read("family_cisco_" + stem)
    assert module.__name__ == ROOT + "read.family_cisco_" + stem
    for name in wanted:
        assert getattr(module, name) is getattr(module, name), name
    refused(AttributeError, getattr, module, "_unknown")
from netops_core import plugins
assert not plugins._ROLES
assert not [name for name in sys.modules if name.startswith(("netops_helper", "netops_auditor", "netops_admin"))]
""")


def test_order_and_values():
    isolated("""
dependency("read.query_catalog.cisco", **CATALOG)
dependency("read.hdiag", triage_routing__CISCO_RUNBOOK_TESTED={"cisco_ios": 1, "cisco_xe": 1})
every, nxos = frozenset({"cisco_ios", "cisco_xe", "cisco_nxos"}), frozenset({"cisco_nxos"})
assert list(read("family_cisco_tables").STEPS.items()) == [
    ("mark_scope", every), ("raw_text", every), ("row_filters", every), ("firmware", every), ("join_early", nxos),
    ("join_late", every), ("narrow", nxos)]
two = frozenset({"cisco_ios", "cisco_xe"})
assert list(read("family_cisco_triage").DIAGNOSTICS.items()) == [
    ("triage_health", every), ("triage_routing", two), ("triage_flow", two), ("wifi_triage", frozenset({"cisco_xe"})),
    ("triage_port", two)]
assert list(read("family_cisco_engine")._IOS_SECURITY_QUERIES) == ["cisco_ios", "cisco_xe"]
for stem in ("tables", "triage", "page"):
    assert read("family_cisco_" + stem).PLATFORMS == every, stem
assert read("family_cisco_triage").CLASSIFIED_OUTPUT is True
assert read("family_cisco_policy").LOG_WINDOW_LIMITS == {"nxos_log_count": 1000}
""")


def test_engine_services():
    isolated("""
engine = read("family_cisco_engine")
dependency("read.query_catalog.cisco", **CATALOG)
adapters = {name: dependency("read.config_cisco_" + name + "_adapter") for name in ("ios", "xe", "nxos")}
page = Box(_ios_family_adapter=calls.to("family"), _ios_capture=calls.to("capture"))
role = Box(ju_page=lambda: page, ar_page=lambda: page, capture_families=lambda: {},
           bind_redactor=calls.to("bind", "bound"), _firmware_fields=lambda support: {"firmware": support},
           PolicyScopeError=PermissionError)
assert engine._ios_family_adapter("cisco_nxos", _engine=role) is adapters["nxos"]
assert engine._ios_family_adapter("cisco_xe", _engine=role) is adapters["xe"]
assert engine._ios_family_adapter("cisco_ios", _engine=role) is adapters["ios"]
own = object()
role.ju_page = lambda: Box(_ios_family_adapter=lambda platform: own)
assert engine._ios_family_adapter("cisco_ios", _engine=role) is own
role.ju_page = lambda: page

# The redactor of NX-OS comes from the plugin, the one of another family is bound by the role.
stream = type("Stream", (), {})
dependency("read.hcfg", config_indented__NxosStreamRedactor=stream)
assert engine._ios_family_redactor("cisco_nxos", _engine=role) is stream
role.capture_families = lambda: {"arista_eos": Box(_ios_family_redactor=lambda platform: platform + "_class")}
assert engine._ios_family_redactor("arista_eos", _engine=role) == "bound"
assert calls[-1] == ("bind", ("arista_eos_class",), {})

# Only the bounded consumer of the role's configuration module may take a capture.
dependency("read.config_cisco_projection", nxos_defaults_command=lambda command: command == "defaults")
def bounded_consumer():
    def feed(data):
        pass
    return feed
adapters["ios"].COMMAND = "show running-config"
host = Box(configuration=Box(bounded_consumer=bounded_consumer))
capture = lambda command, consumer: engine._ios_capture_consumer(command, consumer, "cisco_ios", _engine=role,
                                                                 host=host)
assert capture("show running-config", bounded_consumer())
assert not capture("show version", bounded_consumer())
assert not capture("show running-config", print)

identity = Box(version="9.3(12)", model="N9K")
assert engine._nxos_firmware({"device_identity": identity}, "overlay", _engine=role)["firmware"]
assert engine._nxos_firmware({"device_identity": identity}, "unknown", _engine=role) == {}
assert engine._ios_security_firmware({}, "cisco_ios", "port_security", _engine=role) == {}
assert engine._ios_security_firmware({"device_identity": identity}, "cisco_xe", "x", _engine=role)["firmware"]
assert engine._ios_xe_port_firmware({"device_identity": identity}, "power_inline_detail", _engine=role)["firmware"]
assert engine._ios_xe_port_firmware({"device_identity": identity}, "other", _engine=role) == {}

dependency("read.switch_vpc", consistency=calls.to("consistency", "consistent"),
           compare=lambda rows, number: {"state": "match", "rows": rows, "number": number})
tables = Box(port=lambda name: "port:" + name, parse=calls.to("parse", "parsed"))
ports = lambda query, parameters: engine._nxos_ports_read(
    "cisco_nxos", query, "text", parameters, "ok", 0, identity, host=Box(tables=tables))
assert ports("vpc_member_consistency", None) == {"vpc_consistency": "consistent"}
assert ports("lldp_neighbor_interface", {"interface": "eth1"}) == {"normalized": "parsed"}
assert calls[-1] == ("parse", ("cisco_nxos", "lldp_neighbor", "lldp_neighbor_interface", "text"),
                     {"rc": 0, "status": "ok", "filters": {"local_port": "port:eth1"}, "identity": identity})
assert engine._nxos_ports_read("cisco_ios", "x", "", {}, "ok", 0, host=None) == {}

hdiag = dependency("read.hdiag", triage_routing__ios_read=calls.to("ios_read", "routing"))
assert engine._ios_routing_read("route_lookup", "text", {}, "ok", "cisco_xe", host=None) == "routing"
assert calls[-1] == ("ios_read", ("route_lookup", "text", {}, "ok", "cisco_xe"), {})
normalization = Box(response_envelope=lambda profile, state, sources, **options: {
    "profile": profile, "status": state, "coverage": {}, "options": options})
result = engine._ios_routing_read(sorted(engine._IOS_PROBES)[0], "", {"address": "192.0.2.1"}, "ok",
                                  host=Box(normalization=normalization))
assert result["probe"]["destination"] == "192.0.2.1"
assert result["normalized"] == {"profile": "cisco_ios", "status": "unparsed", "coverage": {"complete": False},
                                "options": {"identity_coverage": False}}
""")


def test_engine_operations():
    isolated("""
engine = read("family_cisco_engine")
audited = []
def audit(function):
    def call(*args, **kwargs):
        audited.append((function.__name__, function.__code__.co_varnames[:function.__code__.co_argcount],
                        function.__code__.co_kwonlyargcount, args, kwargs))
        return function(*args, **kwargs)
    return call
role = Box(_audit_device_call=audit, _ssh_read_state=calls.to("state"), _ssh_read=calls.to("read", {"ok": True}),
           _firmware_fields=lambda support: {"firmware": support}, PolicyScopeError=PermissionError,
           ssh_read=calls.to("ssh_read", {"status": "ok"}))

plan = (("version", {}), ("interface_details", {"interface": "eth1"}), ("route_lookup", {}))
class Runbook:
    def __init__(self, reader, planned, platform):
        assert (planned, platform) == (plan, "cisco_ios")
        self.reader = reader
    def capture(self, query):
        self.reader(query, {})
        return "text"
    def result(self):
        return {"findings": []}
dependency("read.hdiag",
    triage_flow__nxos_path_plan=lambda interface, address: plan, triage_flow__NXOS_PATH_REQUIRED={"version"},
    triage_flow__nxos_path_run=lambda reader, interface, address: {
        "identity": {"os_version": "9.3(12)"}, "reads": [reader(query, values) for query, values in plan]},
    triage_flow__run_cisco_flow=calls.to("flow"), triage_routing__run_cisco_port=calls.to("port"),
    triage_routing__run_cisco_routing=calls.to("routing"), triage_routing__CiscoRunbook=Runbook,
    triage_routing__cisco_runbook_plan=lambda tool, args: plan,
    triage_routing__CISCO_RUNBOOK_TESTED={"cisco_ios": ("IOS", ("15.9(3)M12",))})

# The audit sees the operation and its arguments as before, never the services.
auth = Box(alias="n1", enabled_queries={"version", "route_lookup"}, ssh_platform="cisco_ios", port=22, host="h1",
           read_inventory={"interfaces": ("eth1",)}, require_ssh_query=calls.to("query"),
           require_tcp_port=calls.to("tcp"))
result = engine.triage_nxos_path(auth, "eth1", "192.0.2.1", _engine=role)
assert audited == [("triage_nxos_path", ("auth", "interface", "address"), 0, (auth, "eth1", "192.0.2.1"), {})]
assert [args[2] for name, args, _ in calls if name == "state"] == ["version", "route_lookup"]
assert result["target"] == "n1" and result["reads"][1] == {"ok": False, "reason": "query_not_enabled"}

del calls[:]
host = Box(read_policy=Box(validate_slot=calls.to("slot", "7")),
           normalization=Box(parse_identity=lambda platform, text, table: {"os_version": "15.9(3)M12", "model": "m"}))
result = engine._cisco_runbook(auth, "triage_port", _engine=role, host=host, interface="eth1")
assert [name for name, _, _ in calls] == ["query", "tcp", "slot", "state", "state", "read", "port"]
assert calls[2][1] == ("eth1", "cisco_ios_interface")
assert result["interface"] == "eth1" and "_engine" not in result and "host" not in result
assert "interfaces" not in refused(PermissionError, engine._cisco_runbook, auth, "triage_port", _engine=role, host=host,
                                   interface="eth2")

from netops_core.read.normalization import IdentityError
def no_identity(*args):
    raise IdentityError("identity_unavailable")
unknown = []
Runbook.unknown = lambda self, *args: unknown.append(args)
Runbook.found = lambda self, *args, **values: unknown.append((args, values["query"]))
host.normalization.parse_identity = no_identity
engine._cisco_runbook(auth, "triage_port", _engine=role, host=host, interface="eth1", vrf=None)
assert unknown[0] == ("identity", "version") and unknown[1] == (("link", "unknown"), "interface_details")

del calls[:]
dependency("read.switch_vpc", compare=lambda rows, number: {"state": "match", "rows": rows, "number": number})
pair = [Box(alias=name, host=name, port=22, ssh_platform="cisco_nxos") for name in ("n1", "n2")]
result = engine.vpc_compare(pair, "7", _engine=role, host=host)
assert result["ok"] and result["number"] == 7 and [row["target"] for row in result["rows"]] == ["n1", "n2"]
assert [name for name, _, _ in calls] == ["slot"] + ["state"] * 4 + ["ssh_read"] * 4
assert [args[2] for name, args, _ in calls if name == "ssh_read"] == ["vpc_status", "vpc_member_consistency"] * 2
refused(ValueError, engine.vpc_compare, pair[:1], "7", _engine=role, host=host)
""")


def test_page_services():
    isolated("""
page = read("family_cisco_page")
dependency("read.query_catalog.cisco", **CATALOG)
dependency("read.fhrp", NXOS_GATEWAY_QUERIES={"hsrp"}, XE_DETAIL_KEYS={"hsrp_detail": 1},
           xe_redact_fhrp=calls.to("fhrp", "masked"))
state = Box(output_status=calls.to("status", "ok"))
host = Box(normalization=state, tables=Box(parse=calls.to("parse", {"coverage": {"complete": True}})))
role = Box(_firmware_fields=lambda support: {"firmware": support}, _cli_refused=calls.to("refused", False),
           redact_ios_management=calls.to("management", ("managed", True)),
           redact_nxos_snmp_communities=calls.to("communities", ("", True)),
           nxos_management_output=calls.to("nxos_management", ("nxos", True)))

def state_of(platform, query, **values):
    p = Box(normalized=platform, query=query, parameters={}, holder={}, labels={}, output="text", cleaned="text", rc=0,
            command="show", community_secrets=(), offset=0, page={"next_offset": None}, capture_state="ok",
            verified_device=None, stderr_failure=None, management_complete=None, ios_management_refusal=None)
    page.query_flags(p)
    for name, value in values.items():
        setattr(p, name, value)
    return p

p = state_of("cisco_ios", "ikev2_sa")
assert p.ios_qos_nat_vpn and not p.nxos_overlay
dependency("read.hcfg", sanitize__redact_cisco_sa_keys=calls.to("keys", "without keys"))
page.vendor_secrets(p, _engine=role, host=host)
assert p.output == "without keys" and calls[-1] == ("keys", ("text",), {})

p = state_of("cisco_ios", "snmp_hosts")
page.vendor_secrets(p, _engine=role, host=host)
assert (p.output, p.management_complete) == ("managed", True)
assert [name for name, _, _ in calls[-2:]] == ["status", "management"]
assert calls[-1][1:] == (("snmp_hosts", "text"), {"classic_ios": True})

p = state_of("cisco_ios", "log_warnings")
dependency("read.log_cisco", ios_log_warnings=calls.to("warnings", "warnings"))
page.masked_log(p, _engine=role, host=host)
assert p.cleaned == "warnings" and calls[-1] == ("warnings", ("text",), {})

p = state_of("cisco_ios", "port_security", holder={"device_identity": Box(version="15.9(3)M12", model="m")})
page.firmware(p, _engine=role)
assert p.ios_security and p.labels["firmware"]

p = state_of("cisco_nxos", "mac_table", nxos_health_details={}, nxos_diagnostics={})
dependency("read.tables", tables__NXOS_SCOPED_TABLES={"mac_table"}, tables__NXOS_LOOKUPS=set())
p.qfp_read = p.c9800_read = p.ios_qos_nat_vpn = False
page.structured(p, host=host)
assert p.nxos_diagnostics == {"normalized": {"coverage": {"complete": True}}}
assert ("parse", ("cisco_nxos", "mac_entry", "mac_table", "text"),
        {"rc": 0, "status": "ok", "command": "show", "identity": None}) in calls
""")


def test_policy_proxy_and_transport_services():
    isolated("""
dependency("read.query_catalog.cisco", **CATALOG)
policy, proxy = read("family_cisco_policy"), read("family_cisco_proxy")
host = Box(normalization=Box(normalize_mac=calls.to("mac", "00:00:5e:00:53:01")))
assert policy.validate_slot("0000.5e00.5301", "mac_literal", host=host) == "00:00:5e:00:53:01"
assert calls == [("mac", ("0000.5e00.5301",), {})]
assert policy.validate_slot("192.0.2.0/24", "ip_literal", lookup_only=True, host=host) == "192.0.2.0/24"
assert policy.validate_slot("x", "interface", host=host) is None
refused(ValueError, policy.validate_slot, "a b", "vrf", host=host)
assert policy.prompt_allowed("cisco_xe", "ping", "probe") and not policy.prompt_allowed("cisco_xe", "ping", "other")
assert policy.required_log_filters("cisco_ios", "xe_history", Box(command="show history"))
assert policy.reviewed_log_filters("cisco_nxos", "log_history", "log")
rendered = {"mac": "00:00:5e:00:53:01"}
policy.render("cisco_ios", "mac_table_address", rendered)
assert rendered == {"mac": "0000.5e00.5301"}
policy.render("cisco_nxos", "log_history", rendered)
policy.render("cisco_xe", "xe_history", rendered)
assert [name for name, _, _ in calls[1:]] == ["nxos_window", "xe_window"]

bounded = object()
section = lambda platform, role=bounded, **values: Box(catalog_platform=lambda: platform, account_role=role, **values)
account = lambda tool, args, where: proxy.authorize_account(tool, args, where, ADMIN_BOUNDED_ROLE=bounded)
account("ssh_read", {"query": "ios_admin"}, section("cisco_ios"))
account("switch_read", {"table": "mac_entry"}, section("cisco_xe"))
account("ssh_read", {"query": "other"}, section("cisco_ios", object()))
for platform, query in (("cisco_ios", "xe_admin"), ("cisco_xe", "ios_admin")):
    refused(Exception, account, "ssh_read", {"query": query}, section(platform))

plan = (("version", {}), ("route_lookup", {"address": "192.0.2.1"}))
dependency("read.hdiag", triage_routing__CISCO_RUNBOOK_TESTED={"cisco_ios": 1},
           triage_routing__cisco_runbook_plan=calls.to("plan", plan),
           triage_flow__nxos_path_plan=calls.to("path", plan), triage_flow__NXOS_PATH_REQUIRED={"version"})
where = section("cisco_ios", enabled_queries=("version", "route_lookup"), read_inventory={"addresses": ("192.0.2.1",)},
                rate_limit={"requests": 9})
args = {"address": "192.0.2.1"}
authorize = calls.to("authorize")
assert proxy.authorize_runbook("triage_routing", args, "entry", where, authorize=authorize, valid=lambda *_: True)
assert calls[-2] == ("authorize", ("ssh_read", {"platform": "cisco_ios", "query": "version", "parameters": {}},
                                   "entry", where), {})
assert not proxy.authorize_runbook("triage_routing", args, "entry", section("cisco_nxos"), authorize=None, valid=None)
assert proxy.rate_cost("triage_routing", args, where) == 3
assert proxy.rate_cost("ssh_read", {"platform": "cisco_xe", "query": "xe_history"}, where) == 2
assert proxy.rate_cost("triage_nxos_path", {"interface": "eth1", "address": "192.0.2.1"}, where) == 3
dependency("read.hport", port_errors__bounded_queries=calls.to("bounded", {"interface_details": {"interface": "Gi1"}}))
where = section("cisco_xe", enabled_queries=("interface_details",), read_inventory={"interfaces": ("Gi1",)})
assert proxy.authorize_port_errors("cisco_xe", "interface_errors", {"interface": "Gi1"}, "entry", where, "q", {},
                                   authorize=authorize, enrolled=None) is None
assert calls[-2] == ("bounded", ("cisco_xe", "Gi1", ("interface_details",), {"interfaces": ("Gi1",)}), {})
adapters = [dependency("read.config_cisco_" + name + "_adapter") for name in ("ios", "nxos", "xe")]
dependency("read.config_cisco_projection", PLATFORMS=("cisco_nxos",))
assert proxy.projects_sections("cisco_nxos") and not proxy.projects_sections("cisco_ios")
assert proxy.config_adapter("cisco_nxos") is adapters[1] and proxy.config_adapter("arista_eos") is None

transport = read("family_cisco_transport")
transport.require_log_clock("cisco_xe", "xe_history", Box(require_ssh_query=calls.to("clock")))
assert calls[-1] == ("clock", ("cisco_xe", "clock"), {})
triage = read("family_cisco_triage")
engine = Box(_cisco_runbook=calls.to("runbook", "done"))
assert triage.routing_runbook(engine, "auth", "192.0.2.1", None, 5) == "done"
assert calls[-1] == ("runbook", ("auth", "triage_routing"), {"address": "192.0.2.1", "vrf": None, "sla_id": 5})
tables = read("family_cisco_tables")
p = Box(ios_security=False, profile="cisco_nxos", holder={}, query="q", parameters={"interface": "eth1"},
        table="lldp_neighbor", tables=Box(port=lambda name: "port:" + name))
assert tables.firmware(Box(_nxos_firmware=calls.to("firmware", "fields")), p) == "fields"
assert tables.row_filters(Box(_NXOS_LINK_READS={"q"}), p) == {"local_port": "port:eth1"}
""")


def test_locate_and_stored_configuration_services():
    isolated("""
locate, config = read("family_cisco_locate"), read("family_cisco_config")
dependency("read.query_catalog.cisco", **CATALOG)
class LimitReached(Exception):
    pass
def exhausted(*args):
    raise LimitReached("time_limit")
port = "GigabitEthernet1/0/1"
target = Box(alias="ap", ssh_platform="cisco_xe", enabled_queries=(), read_inventory={"interfaces": (port,)},
             device_types=("switch",), require_ssh_query=lambda *a: None)
host = Box(tables=Box(request=calls.to("request", (None, None, None)), port=lambda name: name))
dependency("read.hport", port_errors__bounded_queries=calls.to("bounded", {"q": {}}), port_errors__read=exhausted)
engine = Box(PolicyScopeError=PermissionError, _audit_device_call=lambda function: function)
reader = locate.port_reader(engine, [target], calls.to("endpoint"), host=host, LimitReached=LimitReached)
assert reader({"vantage": "other", "port": port}) == {
    "ap_port_diagnostics": {"status": "unsupported", "complete": False}}
found = reader({"vantage": "ap", "port": port})
assert found["interface_errors"] == {"status": "time_limit", "complete": False}
assert found["cdp_neighbor"] == found["poe_port"] == {"status": "unsupported", "complete": False}
assert calls[0] == ("request", ("cisco_xe", "cdp_neighbor"), {"interface": port, "device_types": ("switch",)})
dependency("read.hwifi", triage_wifi__c9800_read=exhausted)
dependency("identity.c9800")
reader = locate.client_reader(engine, lambda function: function, None, {}, host=host, LimitReached=LimitReached)
assert reader.__name__ == "c9800_client"
assert reader(target, "00:00:5e:00:53:01", "192.0.2.1")["ok"] is False

adapter = dependency("read.config_cisco_nxos_adapter")
role = Box(_config_firmware_fields=calls.to("fields", {"firmware": 1}), ju_page=None, ar_page=None)
metadata = {"other_capture": {"firmware": {"model": "m", "version": "v"}}}
page = Box(_ios_family_adapter=lambda platform: None)
role.ju_page = role.ar_page = lambda: page
assert config.stored_firmware_fields("cisco_ios", metadata, _engine=role) == {}
assert config.stored_firmware_fields("cisco_nxos", metadata, _engine=role) == {"firmware": 1}
assert calls[-1] == ("fields", (adapter, ("m", "v")), {})
""")


@pytest.mark.parametrize("order", ["direct first", "registry first"])
def test_registry_and_direct_import_share_the_module(order):
    script = f"""
import importlib
from netops_core import registry
from netops_core.api import Family

def direct(stem):
    return importlib.import_module({LAYER!r} + "family_cisco_" + stem)

def registered(stem):
    return registry.layer(Family.CISCO, "read.family_cisco_" + stem)

loaders = (direct, registered) if {order!r} == "direct first" else (registered, direct)
for stem in {STEMS!r}:
    first, second = (load(stem) for load in loaders)
    assert first is second, stem
    assert first.__name__ == {LAYER!r} + "family_cisco_" + stem
    for one, other in ((first, second), (second, first)):
        mark = object()
        one._shared_mark = mark
        assert other._shared_mark is mark
        del one._shared_mark
        assert not hasattr(other, "_shared_mark")

# Changes made through either lookup reach the configuration layer.
from types import SimpleNamespace as Box
config = registered("config")
metadata = {{"other_capture": {{"firmware": {{"version": "v"}}}}}}
role = Box(_config_firmware_fields=lambda adapter, record: (adapter, record))
for load in loaders:
    module = load("engine")
    adapter = object()
    module._ios_family_adapter = lambda platform, *, _engine: adapter
    assert config.stored_firmware_fields("cisco_nxos", metadata, _engine=role) == (adapter, ("v",))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)
