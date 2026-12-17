"""Inputs of the reference and parity tests of the proxy permission and cost units moved to Core and the Fortinet
plugin (m-hproxy5): `port_allowed`, `configuration_arguments`, `recipe_limits`, the Fortinet part of `_authorize_tool`
and of `_rate_cost`, and the default cost.

`CASES` lists the inputs of every unit. `call_k` runs the unit in `netops_core` / `netops_core.plugins.ft.read.costs`
the way the integrated role calls it. The services that stay in the role
(`probe_target_kind`, `adc_validate`, the FortiLink table services, the dispatcher itself) are test doubles here. A
refusal is a result too: `["scope", data]`, `["argument", data]` or `["error", type, text]`.
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from types import SimpleNamespace

from support.k_parity import dec, enc

HERE = Path(__file__).resolve().parents[1]
PIN = HERE / "fixtures" / "k_parity" / "hproxy5.json"

EGRESS = {
    "all": {"allow_dns": True, "allow_icmp": True, "tcp_ports": [22, 443, 8443], "tcp_port_ranges": [(10000, 10010)],
            "udp_ports": [161], "udp_port_ranges": [(2000, 2002)]},
    "none": {"allow_dns": False, "allow_icmp": False, "tcp_ports": [], "tcp_port_ranges": [],
             "udp_ports": [], "udp_port_ranges": []},
    "noprobe": {"allow_dns": False, "allow_icmp": False, "tcp_ports": [22], "tcp_port_ranges": [],
                "udp_ports": [], "udp_port_ranges": []},
}
ADC_QUERIES = ["system_status", "slb_vs_stat", "slb_load", "system_performance"]
INVENTORY = {
    "config_access": ["read", "compare"], "adc_virtual_servers": ["vs1"], "adc_vdoms": ["root"],
    "diagnostic_recipes": ["disk_usage", "ntp_status", "admin_sessions", "session_list", "persistence_list",
                           "waf_attack_logs", "slb_http_traffic_logs", "system_event_logs", "packet_capture",
                           "ping", "traceroute", "nslookup", "http_probe", "health_check_verify", "sniffer",
                           "sessions", "flow", "logs", "speedtest"],
    "diagnostic_virtual_servers": ["vs1"], "addresses": ["192.0.2.5", "192.0.2.6"], "lookup_prefixes": ["198.51.100.128/25"],
    "interfaces": ["port1", "any", "wan1"], "diagnostic_names": ["dns.example.test"],
    "diagnostic_http_endpoints": ["http://192.0.2.7/"], "adc_health_checks": ["hc1"],
    "diagnostic_vdoms": ["root"], "flow_ports": ["443"], "schema_paths": ["firewall/policy"],
    "managed_switches": ["S248EPTF00000001"], "managed_switch_ports": ["port1", "port2"],
    "managed_switch_trunks": ["trunk1", "trunk2"], "managed_switch_trunk_bindings": ["S248EPTF00000001:trunk1"],
}


def section(spec):
    """A target section as the proxy reads it; `spec` is a dict of the facts a case varies."""
    queries = spec.get("queries", ["system_status"])
    inventory = {**INVENTORY, **spec.get("inventory", {})}
    return SimpleNamespace(
        catalog_platform=lambda: spec["platform"], enabled_queries=list(queries), read_inventory=inventory,
        egress=EGRESS[spec.get("egress", "all")], account_role="read-only", rate_limit={"requests": spec.get("rate", 20)},
        fortios_rest_credential=spec.get("credential"), fortios_rest_port=spec.get("rest_port", 443),
        device_types=list(spec.get("device_types", ["firewall"])), ssh_platform=spec["platform"])


def entry(spec):
    return SimpleNamespace(port=spec.get("port", 22), address="192.0.2.1")


def _cases():
    cases = {}
    ports = [22, 0, 1, 65535, 65536, True, "22", None, 161, 10005, 9999, 2001, -1, 22.0]
    cases["port_allowed"] = [(port, name, protocol) for port in ports for name in EGRESS for protocol in ("tcp", "udp")]
    cases["configuration_arguments"] = [
        (tool, args) for tool in ("config_backup", "config_drift", "config_read", "x")
        for args in ({"target": "a", "platform": "fortiadc"}, {"target": "a", "platform": "fortios", "section": "x"},
                     {"target": "a", "platform": "fortinet", "base_snapshot": "s1", "other_snapshot": "s2"},
                     {"target": "a", "platform": "fortinet", "base_snapshot": "s1"},
                     {"target": "a", "platform": "fortinet", "other_snapshot": "s2", "extra": 1},
                     {"target": "a"}, {"platform": "fortiadc"}, {})]
    limits = [(("count", 3, 1, 10), ("timeout", 10, 1, 10)), (("count", 3, 3, 3),), (), (("max_bytes", 16000, 1000, 48000),)]
    cases["recipe_limits"] = [
        (arguments, limit) for arguments in (
            {"recipe": "ping"}, {"recipe": "ping", "count": 3}, {"recipe": "ping", "count": 11}, {"recipe": "ping", "count": 0},
            {"recipe": "ping", "count": True}, {"recipe": "ping", "count": "3"}, {"recipe": "sniffer", "timeout": 10},
            {"recipe": "sniffer", "timeout": 11, "count": 4}, {"recipe": "logs", "max_bytes": 999},
            {"recipe": "logs", "max_bytes": 48001}, {"recipe": "logs", "max_bytes": 48000}, {"recipe": "x", "count": 2.0}, {})
        for limit in limits]

    fortinet = {"platform": "fortinet"}
    adc = {"platform": "fortiadc"}
    auth = []
    for tool in ("config_read", "config_diff"):
        for platform in ("fortios", "fortinet", "fortiadc", "bogus", None):
            for base in (fortinet, adc):
                for access in ([], ["read"], ["compare"], ["read", "compare"]):
                    for port in (22, 9999):
                        args = {"target": "a"} if platform is None else {"target": "a", "platform": platform}
                        auth.append((tool, args, {**base, "inventory": {"config_access": access}, "port": port}))
    auth.append(("config_read", {"target": "a", "platform": "fortios"}, {**fortinet, "inventory": {"config_access": []},
                                                                      "egress": "none"}))
    for base in (adc, fortinet):
        for vs in ("vs1", "vs2"):
            for vdom in (None, "root", "v9"):
                for queries in (ADC_QUERIES, ADC_QUERIES[:3], ADC_QUERIES[1:]):
                    for access in (["read"], []):
                        for port in (22, 9999):
                            args = {"target": "a", "virtual_server": vs, **({} if vdom is None else {"vdom": vdom})}
                            auth.append(("triage_slb", args, {**base, "queries": queries, "port": port,
                                                              "inventory": {"config_access": access}}))
    auth.append(("triage_slb", {"target": "a"}, adc))
    auth.append(("triage_slb", {"target": "a", "virtual_server": "vs1"}, {**adc, "inventory": {"adc_vdoms": []},
                                                                           "queries": ADC_QUERIES}))
    adc_all = {**adc, "queries": ADC_QUERIES}
    for recipe in ("disk_usage", "ntp_status", "admin_sessions", "session_list", "persistence_list", "waf_attack_logs",
                   "slb_http_traffic_logs", "system_event_logs", "unknown"):
        for address in ("", "vs1", "vs9"):
            for source in (None, "192.0.2.5", "203.0.113.9", "198.51.100.192/26", "198.51.100.128/25", "198.51.100.128/24", "bad/1"):
                for base, queries in ((adc, ADC_QUERIES), (adc, []), (fortinet, ADC_QUERIES)):
                    if recipe == "unknown" and source is not None:
                        continue
                    args = {"target": "a", "recipe": recipe, "address": address, "interface": ""}
                    if source is not None:
                        args["source_address"] = source
                    auth.append(("fortios_diagnostics", args, {**base, "queries": queries}))
        auth.append(("fortios_diagnostics", {"target": "a", "recipe": recipe}, adc_all))
    for interface in ("port1", "port9", "any"):
        for address in (None, "192.0.2.5", "203.0.113.9", "198.51.100.133"):
            for source in (None, "192.0.2.6", "203.0.113.8"):
                for base in (adc_all, {**adc, "queries": []}, fortinet):
                    args = {"target": "a", "recipe": "packet_capture", "interface": interface, "address": address}
                    if source is not None:
                        args["source_address"] = source
                    auth.append(("fortios_diagnostics", args, base))
    turn = 0
    for recipe in ("ping", "traceroute", "nslookup", "http_probe", "health_check_verify", "sniffer", "x"):
        for address in ("192.0.2.5", "203.0.113.9", "dns.example.test", "http://192.0.2.7/", "192.0.2.05", ""):
            for interface in ("", "port1", "port9"):
                adc_extras = ({}, {"source_address": "192.0.2.6"}, {"source_port": 80}, {"count": 5},
                              {"health_check": "hc1"}, {"timeout": 60}, {"vdom": "root"}, {"since": "x"},
                              {"count": 5, "health_check": "hc1"})
                for extra in (adc_extras if address == "192.0.2.5" else (adc_extras[turn % len(adc_extras)],)):
                    turn += 1
                    for egress in ("all", "noprobe"):
                        args = {"target": "a", "recipe": recipe, "address": address, "interface": interface, **extra}
                        auth.append(("fortios_diagnostics", args, {**adc_all, "egress": egress}))
        auth.append(("fortios_diagnostics", {"target": "a", "recipe": recipe, "address": "192.0.2.5"}, adc_all))
    extras = ({}, {"timeout": 10}, {"timeout": 11}, {"vdom": "root"}, {"vdom": "v9"},
              {"source_address": "192.0.2.6"}, {"source_address": "203.0.113.9"},
              {"source_address": "198.51.100.128/25"}, {"source_address": ""}, {"destination_port": 443},
              {"destination_port": 80})
    turn = 0
    for recipe in ("ping", "traceroute", "sniffer", "sessions", "flow", "logs", "speedtest", "disk_usage", "x"):
        for address in ("192.0.2.5", "203.0.113.9", "198.51.100.133", "198.51.100.128/25", "198.51.100.128/24", "dns.example.test", "dns9.example.test",
                        "2001:db8::1", "", None):
            for interface in ("port1", "any", "port9", ""):
                for extra in (extras if address == "192.0.2.5" else (extras[turn % len(extras)],)):
                    turn += 1
                    args = {"target": "a", "recipe": recipe, "address": address, "interface": interface, **extra}
                    if recipe in ("x", "disk_usage") and (extra or interface != "port1"):
                        continue
                    auth.append(("fortios_diagnostics", args, {**fortinet, "queries": ["system_status"]}))
        auth.append(("fortios_diagnostics", {"target": "a", "recipe": recipe, "address": "192.0.2.5", "interface": "port1"},
                     {**fortinet, "queries": []}))
        auth.append(("fortios_diagnostics", {"target": "a", "recipe": recipe, "address": "192.0.2.5", "interface": "port1"},
                     {**{"platform": "cisco_ios"}, "queries": ["system_status"]}))
    for tool in ("wifi_clients", "wifi_aps_live", "wifi_rogue", "fortiswitch_overview", "firewall_policy_hits"):
        for base in (fortinet, adc, {"platform": "cisco_xe"}):
            for credential in (None, "token"):
                for rest_port in (443, 9999, True):
                    for egress in ("all", "none"):
                        auth.append((tool, {"target": "a"}, {**base, "credential": credential, "rest_port": rest_port,
                                                             "egress": egress}))
    for platform in ("fortinet", "fortiadc", "ruckus_unleashed", "cisco_xe", "cisco_nxos", "juniper_junos"):
        for queries in (["system_status"], [], ["version", "c9800_client_detail"], ["system_info"]):
            for credential in (None, "token"):
                for rest_port in (443, 9999):
                    for args in ({"target": "a"}, {"target": "a", "mac": "00:00:5e:00:53:01"}, {"target": "a", "name": "x"}):
                        auth.append(("wifi_triage", args, {"platform": platform, "queries": queries, "credential": credential,
                                                           "rest_port": rest_port}))
    for base in (fortinet, adc, {"platform": "cisco_nxos"}):
        for queries in (["system_status", "route_lookup", "policy_lookup_ipv4"], ["system_status", "route_lookup"], []):
            for args in ({"target": "a"}, {"target": "a", "interface": "port1"}):
                auth.append(("triage_flow", args, {**base, "queries": queries}))
    for base in (fortinet, adc):
        for queries in (["system_status"], []):
            for path in ("firewall/policy", "firewall/other"):
                auth.append(("schema_read", {"target": "a", "path": path}, {**base, "queries": queries}))
    auth.append(("schema_read", {"target": "a"}, fortinet))
    seen, unique = set(), []
    for case in auth:
        key = json.dumps(enc(list(case)), sort_keys=True)
        if key not in seen:
            seen.add(key)
            unique.append(case)
    cases["authorize"] = unique

    costs = []
    sections = [None, {"platform": "fortinet"}, {"platform": "fortiadc"}, {"platform": "cisco_ios"},
                {"platform": "fortinet", "queries": ["ipsec_summary", "system_status", "routing_table", "ike_errors",
                                                      "ike_gateway_detail", "ipsec_tunnel_detail"]},
                {"platform": "fortinet", "queries": ["system_status", "routing_table"]},
                {"platform": "fortinet", "queries": ["interface_vlan_ids", "policy_routes_ipv4", "policy_route_match_ipv4"]},
                {"platform": "fortinet", "queries": ["policy_routes_ipv4"]}]
    for tool in ("firewall_policy_hits", "triage_vpn", "ssh_read", "wifi_clients", "wifi_aps_live", "wifi_rogue",
                 "fortiswitch_overview", "triage_flow", "triage_slb", "schema_read", "fortios_diagnostics", "wifi_triage",
                 "triage_health", "config_backup", "config_drift", "dns_probe", "network_overview", "unknown_tool"):
        for spec in sections:
            for token in (None, "token"):
                for args in (None, {}, {"platform": "fortinet", "query": "lldp_details"},
                             {"platform": "fortinet", "query": "interface_list"}, {"platform": "fortinet", "query": "other"},
                             {"platform": "fortiadc", "query": "interface_list"},
                             {"platform": "cisco_ios", "query": "interface_list"}):
                    if tool not in ("ssh_read", "triage_flow") and args not in (None, {}):
                        continue
                    if tool == "triage_flow" and spec is not None and spec["platform"] == "cisco_ios":
                        continue  # a Cisco triage is priced by the role's own rule
                    costs.append((tool, token, spec, args))
    cases["rate_cost"] = costs

    locate = []
    for platform in ("fortinet", "fortiadc"):
        for inventory in ({}, {"managed_switches": []}, {"managed_switches": ["S248EPTF00000001", "S248EPTF00000002"],
                                                         "managed_switch_trunk_bindings": ["S248EPTF00000001:trunk1",
                                                                                           "S248EPTF00000002:trunk2",
                                                                                           "S248EPTF00000002:trunk1"]},
                          {"managed_switch_ports": []}, {"managed_switch_trunks": []}):
            for queries in ([], ["managed_switch_lldp", "switch_trunk_status", "switch_lldp_port"],
                            ["managed_switch_lldp", "switch_trunk_status"],
                            ["managed_switch_port_stats"], ["managed_switch_port_vlans", "interface_vlan_ids"],
                            ["managed_switch_lldp", "switch_trunk_status", "switch_lldp_port", "managed_switch_port_stats",
                             "managed_switch_port_vlans", "interface_vlan_ids"]):
                for rate in (3, 20, 100):
                    for token in (None, "token"):
                        locate.append(({"platform": platform, "queries": queries, "inventory": inventory, "rate": rate},
                                       token))
    cases["locate_cost"] = locate

    switch = []
    for platform in ("fortinet", "fortiadc"):
        for table in ("lag", "vlan", "mclag", "port_vlan", "interface_errors", "dhcp_binding", "mac_entry", "route",
                      "interface", "neighbor_l3", "x"):
            for serial in (None, "S248EPTF00000001", "S248EPTF99999999"):
                for costs_kind in ("none", "lag", "vlan", "mclag"):
                    for interface in (None, "port1", "port9"):
                        if serial is None and costs_kind != "none":
                            continue
                        switch.append((platform, table, {"managed_switch": serial, "interface": interface}, costs_kind))
    cases["switch_cost"] = switch
    return cases


CASES = _cases()
SOURCE_COUNTS = {"lag": 2, "vlan": 0}
MANAGED_READER_NAMES = ("lag", "vlan")


def _costs(kind):
    if kind == "none":
        return {}
    return {kind: lambda inventory: 3 + len(inventory.get("managed_switches", ()))}


def _probe_target_kind(value):
    """A test double of the role's classifier of a ping or traceroute target (it stays in the role)."""
    if isinstance(value, str) and ":" in value:
        try:
            address = ipaddress.IPv6Address(value)
        except ValueError:
            return None
        return 6 if str(address) == value and not (address.is_multicast or address.is_unspecified) else None
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return "name" if re.fullmatch(r"[a-z][a-z0-9.-]{0,252}", value) else None
    return 4 if not (address.is_multicast or address.is_unspecified or int(address) == 4294967295) else None


def _adc_validate(recipe, address, interface, count, timeout, max_bytes, vdom=None, health_check=None, *,
                  source_address=None):
    """A test double of `Diagnostics.adc_validate` bound to the role's read policy (it stays in the role)."""
    from netops_core.plugins.ft.read.fortios_diagnostics import ADC_RECIPES
    probes = ("ping", "traceroute")
    names = {"nslookup": r"[a-z][a-z0-9.-]{0,252}", "http_probe": r"http://(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[1-9][0-9]{0,4})?/"}

    def unicast(value, message="a canonical unicast IPv4 address is required"):
        try:
            ip = ipaddress.IPv4Address(value)
        except ValueError:
            raise ValueError(message) from None
        if str(ip) != value or ip.is_multicast or ip.is_unspecified or int(ip) == 4294967295:
            raise ValueError(message)

    if not isinstance(recipe, str) or recipe not in ADC_RECIPES:
        raise ValueError("unknown FortiADC diagnostic recipe")
    if recipe in names:
        if not isinstance(address, str) or not re.fullmatch(names[recipe], address):
            raise ValueError("a canonical DNS name or HTTP endpoint is required")
    else:
        unicast(address)
    if vdom is not None:
        raise ValueError("config_platform_not_supported: VDOM selection is deferred")
    if recipe in probes:
        if interface != "" and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,63}", interface):
            raise ValueError("invalid interface")
        if source_address is not None:
            unicast(source_address, "a canonical unicast IPv4 source address is required")
    elif interface != "" or source_address is not None:
        raise ValueError("FortiADC source selectors apply only to ping and traceroute")
    if recipe == "health_check_verify":
        if not isinstance(health_check, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", health_check):
            raise ValueError("an enrolled FortiADC health check name is required")
        if interface != "" or type(count) is not int or not 1 <= count <= 5:
            raise ValueError("health_check_verify takes interface \"\" and count 1-5")
    elif type(count) is not int or count != 3 or health_check is not None:
        raise ValueError("FortiADC diagnostics take count 3; the appliance controls the ping repeat count")
    for value, low, high in ((timeout, 1, 60 if recipe in ("traceroute", "health_check_verify") else 10), (max_bytes, 1000, 16000)):
        if type(value) is not int or not low <= value <= high:
            raise ValueError("diagnostic limits are invalid")


def _managed_sources(table, serial, inventory):
    if serial not in inventory.get("managed_switches", ()):
        raise ValueError("the managed switch is outside target policy")
    return [None] * SOURCE_COUNTS.get(table, 0)


def _lease_selectors(profile, inventory, interface=None):
    return tuple({"interface": name} for name in inventory.get("interfaces", ()) if interface is None or name == interface)


def _result(call):
    """The value, or the refusal itself (kind and details) - both are part of the behaviour; in JSON form."""
    try:
        return ["value", call()]
    except Exception as error:  # noqa: BLE001
        name = type(error).__name__
        if name in ("PolicyScopeError", "ScopeRefused"):
            return ["scope", dict(error.data or {})]
        if name in ("ToolArgumentsError", "PlanArgumentError"):
            if name == "ToolArgumentsError":
                return ["argument", dict(error.data)]
            return ["argument", {"field": error.field, "hint": error.hint}]
        return ["error", name, str(error)]


def call_k(name, args):
    from netops_core import tools
    from netops_core.plugins.ft.read import costs
    from netops_core.plugins.ft.read.proxy_tools import FAMILY, WIFI_REST_TOOLS
    from netops_core.read import authorize, proxy_contract
    if name == "port_allowed":
        return _result(lambda: authorize.port_allowed(args[0], EGRESS[args[1]], args[2]))
    if name == "configuration_arguments":
        return _result(lambda: costs.configuration_arguments(*args))
    if name == "recipe_limits":
        return _result(lambda: costs.recipe_limits(*args))
    if name == "authorize":
        tool, arguments, spec = args
        return _result(lambda: _authorize_k(tool, arguments, entry(spec), section(spec)))
    triage_reads = proxy_contract.compose_tools(frozenset(), FAMILY).TRIAGE_READS
    if name == "rate_cost":
        tool, token, spec, arguments = args

        def price():
            value = costs.rate_cost(tool, token, None if spec is None else section(spec), arguments)
            return authorize.default_cost(tool, triage_reads, costs.rest_surcharge(tool, token)) if value is None else value
        return _result(price)
    if name == "locate_cost":
        spec, token = args
        target = section(spec)

        def locate():
            profile = target.catalog_platform()
            return min(proxy_contract.LOCATE_MAX_READS, target.rate_limit["requests"],
                       7 + costs.locate_switch_reads(profile, target) + costs.locate_trunk_reads(profile, target)
                       + (3 if token else 0))
        return _result(locate)
    if name == "switch_cost":
        platform, table, arguments, kind = args
        target = section({"platform": platform, "queries": ["system_status"]})

        def priced():
            readers = {reader: None for reader in MANAGED_READER_NAMES}
            value = costs.switch_read_cost(platform, table, arguments, target, managed_readers=readers,
                                           managed_costs=_costs(kind), managed_sources=_managed_sources,
                                           lease_selectors=_lease_selectors)
            return 1 if value is None else value  # the role prices the other profiles and tables itself
        return _result(priced)
    raise KeyError(name)


def _authorize_k(tool, args, target_entry, target):
    """The Fortinet branches of `Proxy._authorize_tool` in the order of the role's dispatcher (test double)."""
    from netops_core import tools
    from netops_core.plugins.ft.read import costs
    from netops_core.read.authorize import require
    wifi_rest = {"wifi_clients", "wifi_aps_live", "wifi_rogue", "fortiswitch_overview", "firewall_policy_hits"}
    if tool in ("config_read", "config_diff"):
        return costs.authorize_config(tool, args, target_entry, target)
    if tool == "triage_slb":
        return costs.authorize_triage_slb(args, target_entry, target)
    if tool == "fortios_diagnostics":
        return costs.authorize_fortios_diagnostics(args, target, probe_target_kind=_probe_target_kind,
                                                   adc_validate=_adc_validate)
    if tool in wifi_rest:
        return costs.authorize_wifi_rest(target)
    if tool == "wifi_triage":
        profile = target.catalog_platform()
        require(profile in ("fortinet", "ruckus_unleashed", "cisco_xe"), "platform")
        if profile == "cisco_xe":
            if args.get("mac") is None:
                raise tools.PlanArgumentError("mac", "Catalyst 9800 requires one client MAC")
            require({"version", "c9800_client_detail"} <= set(target.enabled_queries), "enabled_queries")
            return
        if profile == "ruckus_unleashed":
            if args.get("name") is not None:
                raise tools.PlanArgumentError("name", "Ruckus Unleashed requires mac or ip")
            require({"system_info", "ruckus_client"} <= set(target.enabled_queries), "enabled_queries")
            return
        return costs.authorize_wifi_triage(target)
    if tool == "triage_flow":
        if args.get("interface") is not None:
            raise tools.PlanArgumentError("interface", "interface applies to Cisco triage_flow")
        return costs.authorize_triage_flow(target)
    if tool == "schema_read":
        return costs.authorize_schema_read(args, target)
    raise KeyError(tool)


def pinned():
    return {name: [(tuple(dec(case["in"])), case["out"]) for case in cases]
            for name, cases in json.loads(PIN.read_text(encoding="utf-8")).items()}
