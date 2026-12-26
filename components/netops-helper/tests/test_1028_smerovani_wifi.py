"""The FortiOS routing, flow and wireless rules are in the Fortinet plugin; the Helper keeps the common steps, the
parts of the other platforms, its own exceptions and a call under the names that other modules take."""

import ast
from pathlib import Path

import pytest

from netops_core import api
from netops_helper import plugin_host, triage_flow, triage_health, triage_routing, triage_wifi, wifi_common, wifi_parse

SOURCE = Path(triage_health.__file__).resolve().parent
# module of the role: (layer of the plugin, functions that the role still calls, names it takes from the plugin as they
# are, names that only the plugin has)
MOVED = {
    "triage_flow": ("read.flow_parsers", "run", "",
                    "policy_lookup sessions STEPS PLANNED_READS SESSION_REPORTED "
                    "VERDICTS NOT_SIMULATED INGRESS_ASSUMPTION SESSION_NOTE _ADDRESS _ORG_HOOK _SESSION_TOTAL "
                    "_PROMPT_LINE HEAD_LINES HEAD_WIDTH _empty_list head"),
    "triage_routing": ("read.routing_parsers",
                       "vdom_mode route_lookup policy_routes arp_table run route_database bgp_neighbors",
                       "",
                       "_INTERFACE_NAME STEPS PLANNED_READS ROUTE_DATABASE_QUERIES BGP_NEIGHBOR_QUERIES "
                       "NOT_SIMULATED _IPV4 identity _VRF _route_entry _covers _policy_route_tuple_criterion _MAC "
                       "_RIB_CODES _RIB_LEGEND_ITEM _RIB_HEAD _RIB_NEXT _RIB_REST _RIB_INACTIVE _rib_entry _BGP_HEAD "
                       "_BGP_FIELDS _BGP_KNOWN _BGP_CAPABILITY _BGP_FAMILY _BGP_ACCEPTED _BGP_ANNOUNCED "
                       "_BGP_DETAIL_FIELDS _bgp_detail_complete"),
    "triage_wifi": ("read.wifi_events", "run full_page",
                    "LOCATE_NOT_CORRELATED valid_ip _source overview",
                    "EVENT_LINES HISTORY_LIMIT MAX_RESULT_BYTES RSSI_DETAIL arp_rows _event_order significant_history "
                    "compact_event _rest_failure_fields _REST_CODES "
                    "PLANNED_READS RSSI_UNAVAILABLE LOCATE_DETAIL WIFI_REASONS BUSY_PERCENT RETRY_PERCENT "
                    "INTERFERING_APS STRONG_NEIGHBOR_DBM _ARP_ROW identity _REST_SUBCODES "
                    "_rest_failure_detail"),
    "wifi_parse": ("read.wifi_parsers",
                   "parse_wtp_status event_record parse_events summarize", "",
                   "fortios_wtp_count fortios_station_signal _new_radio _radio_value parse_vap_status parse_scan _peaks "
                   "parse_controller_status parse_controller_statistics parse_rf_analysis _event_time _field_int "
                   "_event_fields _mac filter_events_by_mac"),
}
MODULES = {"triage_flow": triage_flow, "triage_routing": triage_routing, "triage_wifi": triage_wifi,
           "wifi_parse": wifi_parse}
CALLS, TAKEN, GONE = ([(module, name) for module, row in MOVED.items() for name in row[column].split()]
                      for column in (1, 2, 3))


def plugin(module):
    return plugin_host.family_layer("fortinet", MOVED[module][0])


def defined(path):
    found = {}
    for node in ast.parse(Path(path).read_text(encoding="utf-8")).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            found[node.name] = node
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            found.update((target.id, node) for target in targets if isinstance(target, ast.Name))
    return found


@pytest.mark.parametrize(("module", "name"), [*CALLS, *TAKEN, *GONE, ("wifi_parse", "PARSERS")])
def test_the_plugin_has_the_name(module, name):
    assert hasattr(plugin(module), name)


@pytest.mark.parametrize("module", MOVED)
def test_the_plugin_module_imports_no_role(module):
    for node in ast.walk(ast.parse(Path(plugin(module).__file__).read_text(encoding="utf-8"))):
        names = [item.name for item in node.names] if isinstance(node, ast.Import) else \
            [node.module or ""] if isinstance(node, ast.ImportFrom) else []
        assert not any(name.startswith("netops_helper") for name in names)


@pytest.mark.parametrize(("module", "name"), [*TAKEN, *GONE, ("wifi_parse", "PARSERS")])
def test_the_role_no_longer_defines_the_name(module, name):
    assert name not in defined(SOURCE / f"{module}.py")


@pytest.mark.parametrize(("module", "name"), CALLS)
def test_the_role_only_calls_the_plugin(module, name):
    *imports, last = defined(SOURCE / f"{module}.py")[name].body
    assert all(isinstance(node, ast.ImportFrom) for node in imports)
    assert isinstance(last, (ast.Return, ast.Expr))
    assert name in {node.attr for node in ast.walk(last) if isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Call) and node.value.func.id == "_fortios"}


@pytest.mark.parametrize(("module", "name"), TAKEN)
def test_the_role_gives_the_object_of_the_plugin(module, name):
    assert getattr(MODULES[module], name) is getattr(plugin(module), name)


@pytest.mark.parametrize(("module", "name"), GONE)
def test_the_role_no_longer_hands_out_the_name(module, name):
    assert not hasattr(MODULES[module], name)


@pytest.mark.parametrize("module", MOVED)
def test_an_unknown_name_is_an_attribute_error(module):
    with pytest.raises(AttributeError, match="no_such_name"):
        MODULES[module].no_such_name


@pytest.mark.parametrize(("module", "name", "args"), [
    ("triage_routing", "route_lookup", ("",)), ("triage_routing", "policy_routes", ("x", "192.0.2.1")),
    ("triage_routing", "arp_table", ("",)),
])
def test_the_refusal_of_a_moved_rule_is_the_one_of_the_role(module, name, args):
    with pytest.raises(api.Unparsed):
        getattr(plugin(module), name)(*args)
    with pytest.raises(triage_health.Unparsed):
        getattr(MODULES[module], name)(*args)


def test_the_parsers_with_services_are_those_of_the_role_and_the_others_those_of_the_plugin():
    own, rules = wifi_parse.PARSERS, plugin("wifi_parse").PARSERS
    assert set(own) == set(rules)
    bound = {query for query in own if own[query] is not rules[query]}
    assert {own[query] for query in bound} == {wifi_parse.parse_wtp_status, wifi_parse.parse_events}


def test_a_replaced_run_of_the_role_reaches_the_engine_step(monkeypatch):
    for module in (triage_flow, triage_routing, triage_wifi):
        monkeypatch.setattr(module, "run", lambda *args, **keywords: "replaced")
        assert module.run() == "replaced"
    monkeypatch.undo()
    with pytest.raises(triage_health.UnsupportedPlatform, match="the identity read failed"):
        triage_routing.run(lambda *_: {"ok": False, "reason": "timeout"}, lambda: None, "192.0.2.1", "fw")


def test_the_line_split_and_the_band_of_the_role_reach_the_plugin(monkeypatch):
    seen = []
    monkeypatch.setattr(wifi_parse, "_split", lambda line: seen.append(line))
    assert wifi_parse.summarize("wifi_ap_status", "    name : x")["unparsed"] == [1] and seen == ["    name : x"]
    monkeypatch.setattr(wifi_common, "phy_band", lambda mode: "band of " + mode)
    event = dict(type="event", subtype="wireless", eventtime="1767323045000000000", tz="+0000", radioband="x",
                 date="2026-01-02", time="03:04:05")
    assert wifi_parse.event_record(event, 1)["band"] == "band of X"


def test_the_page_checks_the_history_of_the_role():
    with pytest.raises(ValueError, match="history_limit"):
        triage_wifi.full_page({}, 0, 0)
