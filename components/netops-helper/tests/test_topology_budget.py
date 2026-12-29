"""Per-target live topology reservations through the Helper proxy."""

import json

import pytest

from netops_core import tools
from netops_helper import plugin_host, query_catalog, registry, sources
from netops_helper.overview.model import Scope
from netops_helper.topology.plan import plan
from test_fabric_engine_public import HOST_KEY, PIN, PLATFORM as FABRIC, VM, Switch
from test_fabric_engine_triage_health import VERIFIED
from test_firewall_routing_r2 import LIVE
from test_fortigate_tables import fixture as fortigate_capture
from test_network_overview import SECRET, setup  # noqa: F401
from test_network_overview_eos import BASE, PROFILE as EOS, enrolled, eos_output
from test_network_overview_fortinet import Device, capture
from test_topology import FORTI_QUERIES, SERIALS, forti_answers, forti_options, topology

CAPS = {EOS: 17, "exos": 27, FABRIC: 28, "fortinet": 17, "juniper_junos": 11, "juniper_junos_els": 15}
CISCO = ("cisco_ios", "cisco_xe", "cisco_nxos")


def prepare(setup, source="live"):
    request = {"jsonrpc": "2.0", "id": "prepare", "method": "tools/call",
               "params": {"name": "topology", "arguments": {"source": source}}}
    proxy = setup.bridge.proxy
    message = json.loads(proxy.request(json.dumps(request).encode()))
    proxy._clear_pending("prepare")
    row, = message["params"]["arguments"]["overview_plan"]["rows"]
    assert row["reason"] is None, row["reason"]
    return row["steps"]


def full_plan(platform):
    """Enroll just the sources of the longest local plan, including optional joins."""
    types = ("firewall",) if platform in {"fortinet", "juniper_junos"} else ("switch",)
    enabled = tuple(query_catalog.READ_QUERIES[platform])
    if platform == "juniper_junos":
        enabled += ("non_els_srx_vlans",)
    scope = Scope(platform, enabled, {}, types, False)
    steps = plan(scope, {})
    identity = sources.identity_query(platform)
    queries = [item["query"] for step in steps
               for item in sources.step_sources(scope, step["tool"], step["arguments"])]
    needed = tuple(dict.fromkeys((identity, *queries)))
    if platform == "fortinet":
        entry = forti_options((), enabled=needed)
    else:
        entry = enrolled("unit-10", 10, platform, needed, types=types, requests=60)
        if platform == FABRIC:
            entry.update(host_key=HOST_KEY, host_key_fingerprint=PIN)
    return entry, steps


@pytest.mark.parametrize("platform,cap", CAPS.items())
def test_full_live_plan(setup, platform, cap):
    entry, steps = full_plan(platform)
    setup.configure(entry)
    snapshot = prepare(setup, "snapshot")
    assert not setup.bridge.proxy.rate_history
    priced = prepare(setup)
    assert snapshot == priced
    assert [s["spec"]["id"] for s in priced] == [step["id"] for step in steps]
    assert all(s["reason"] is None for s in priced), priced
    identity = sources.identity_query(platform)
    for step in priced:
        spec = step["spec"]
        queries = [item["query"] for item in spec["sources"]]
        assert queries.count(identity) == 1
        # Each joined read checks identity. The local switch also reads its interface list.
        checks = len(queries) - 1 + queries.count("local_switch_vlans")
        expected = 7 if platform == FABRIC else max(1, 2 * checks)
        assert spec["cost"] == expected, spec
    costs = {s["spec"]["id"]: s["spec"]["cost"] for s in priced}
    assert sum(costs.values()) == registry.multi_target_command_cap("topology", platform) == cap, costs
    assert len(setup.bridge.proxy.rate_history[entry["name"]]) == cap


@pytest.mark.parametrize("platform", CAPS)
def test_inventory_with_only_identity_and_lldp(setup, platform):
    entry, _ = full_plan(platform)
    identity = sources.identity_query(platform)
    lldp = entry["helper"]["enabled_queries"][1]
    entry["helper"]["enabled_queries"] = [identity, lldp]
    setup.configure(entry)
    priced = prepare(setup)
    allowed = {s["spec"]["id"]: s["spec"]["cost"] for s in priced if s["reason"] is None}
    expected = {"lldp": 7} if platform == FABRIC else {"lldp": 2, f"redundancy:{identity}": 1}
    assert allowed == expected, priced
    assert {s["reason"] for s in priced} == {None, "policy_scope"}
    assert len(setup.bridge.proxy.rate_history[entry["name"]]) == sum(expected.values())


@pytest.mark.parametrize("platform", [*CAPS, *CISCO, "linux", "fortios", "fortiadc", "unknown"])
def test_other_tools_and_unlisted_platforms_keep_the_default(platform):
    for tool, default in tools.MULTI_TARGET.items():
        if tool != "topology" or platform not in (*CAPS, *CISCO):
            assert registry.multi_target_command_cap(tool, platform) == default


@pytest.mark.parametrize("platform", CISCO)
def test_cisco_proxy_hook_is_used_as_soon_as_present(monkeypatch, platform):
    layer = plugin_host.family_layer(platform, "read.proxy")
    monkeypatch.delattr(layer, "command_cap", raising=False)
    assert registry.multi_target_command_cap("topology", platform) == tools.MULTI_TARGET["topology"]

    def cap(tool, profile):
        assert (tool, profile) == ("topology", platform)
        return 19

    monkeypatch.setattr(layer, "command_cap", cap, raising=False)
    assert registry.multi_target_command_cap("topology", platform) == 19


def test_registration_errors_are_not_a_default_cap(monkeypatch):
    def missing(platform, name):
        raise KeyError(name)

    monkeypatch.setattr(plugin_host, "family_layer", missing)
    with pytest.raises(KeyError, match="read.proxy"):
        registry.multi_target_command_cap("topology", "cisco_ios")


def test_eos_live_uses_the_full_plan_and_checks_the_trunk_join(setup):
    entry, _ = full_plan(EOS)
    setup.configure(entry)
    replies = {query_catalog.READ_QUERIES[EOS][name].command: (BASE / f"{name}.txt").read_text()
               for name in ("lldp_neighbors_detail", "interfaces_trunk", "lag_summary", "vlans")}
    setup.handlers[entry["address"]] = lambda cmd, _: replies[cmd] if cmd in replies else eos_output(cmd, pair=True)
    node, = topology(setup, source="live")["nodes"]
    assert sum(read["commands_reserved"] for read in node["reads"]) == len(setup.calls) == CAPS[EOS]
    assert node["reads"][0]["id"] == "lldp" and node["reads"][0]["status"] == "ok"
    reads = ("show lldp neighbors detail", "show interfaces status", "show interfaces trunk",
             "show interfaces status", "show port-channel dense", "show vlan", "show mlag detail",
             "show mlag interfaces")
    expected = [line for cmd in reads for line in ("show version", cmd)]
    assert [cmd for _, cmd in setup.calls] == [*expected, "show version"]


def test_fabric_engine_sessions_include_logout_but_no_edp(setup, monkeypatch):
    entry, steps = full_plan(FABRIC)
    assert [step["id"] for step in steps] == ["lldp", "interface", "lag", "vlan"]
    setup.configure(entry, extra_credentials={
        entry["credential"]: {"kind": "password", "login": "observer", "value": SECRET}})
    queries = ("lldp_neighbors", "port_state", "lag", "vlan_summary")
    wire = Switch(output={VM[q]["command"]: VM[q]["text"] for q in queries})
    monkeypatch.setattr(plugin_host.xt_layer("identity.fabric_engine_ssh"), "_Terminal", wire.terminal)
    node, = topology(setup, source="live")["nodes"]
    assert [r["commands_reserved"] for r in node["reads"]] == [7] * len(queries)
    assert len(wire.commands) == CAPS[FABRIC], wire.commands
    proxy = plugin_host.xt_layer("read.proxy_extreme")
    for index, query in enumerate(queries):
        session = wire.commands[index * 7:(index + 1) * 7]
        assert session == [*VERIFIED[:-1], VM[query]["command"], VERIFIED[-1], "logout"]
        # The standalone rate cost excludes logout. Planned reads count every line on the wire.
        assert proxy.rate_cost("ssh_read", {"platform": FABRIC, "query": query}, None) == len(session) - 1


def test_fortigate_reserves_membership_and_the_local_switch_companion(setup, monkeypatch):
    entry, _ = full_plan("fortinet")
    setup.configure(entry)
    answers = {**forti_answers(),
               "diagnose lldp rx neighbor summary": fortigate_capture("lldp"),
               "get system ha status": capture("ha_status", "80f_active_passive"),
               "get system interface physical": fortigate_capture("physical"),
               "show system virtual-switch": LIVE["60f"]["virtual-switch"],
               "get system interface": LIVE["60f"]["switch-interfaces"],
               "show system interface": fortigate_capture("vlans")}
    wire = Device(monkeypatch, answers=answers)
    node, = topology(setup, source="live")["nodes"]
    assert sum(r["commands_reserved"] for r in node["reads"]) == CAPS["fortinet"]
    # The single-VDOM replies need neither optional membership lookup.
    identity = "get system status"
    assert wire.commands == [
        identity, "diagnose lldp rx neighbor summary", identity, "get system interface physical",
        identity, "show system virtual-switch", identity, "get system interface",
        identity, "show system interface", identity, identity, "get system ha status",
    ]


@pytest.mark.parametrize("children,vdoms", [(SERIALS, ()), ((), ("root",))])
def test_extended_fortigate_plan_only_reserves_a_prefix(setup, children, vdoms):
    entry, _ = full_plan("fortinet")
    enabled = dict.fromkeys((*entry["helper"]["enabled_queries"], *FORTI_QUERIES))
    setup.configure(forti_options(children, enabled=enabled, vdoms=vdoms))
    snapshot = prepare(setup, "snapshot")
    live = prepare(setup)
    assert [s["spec"] for s in live] == [s["spec"] for s in snapshot]
    costs = [s["spec"]["cost"] for s in snapshot if s["reason"] is None]
    eligible = [s["reason"] for s in live if s["reason"] != "policy_scope"]
    count = eligible.count(None)
    assert 0 < count < len(costs)
    assert eligible == [None] * count + ["read_limit"] * (len(costs) - count)
    assert sum(costs[:count]) <= CAPS["fortinet"] < sum(costs[:count + 1])
    assert len(setup.bridge.proxy.rate_history["controller"]) == sum(costs[:count])


def test_snapshot_keeps_its_sources_when_the_live_quota_is_spent(setup):
    entry, _ = full_plan(EOS)
    entry["helper"]["rate_limit"]["requests"] = CAPS[EOS]
    setup.configure(entry)
    first = prepare(setup)
    assert all(step["reason"] is None for step in first)
    second = prepare(setup)
    assert len(second) == len(first)
    assert all(step["reason"] == "rate_limited" and step["retry_after_seconds"] > 0 for step in second)
    assert prepare(setup, "snapshot") == first
    assert len(setup.bridge.proxy.rate_history[entry["name"]]) == CAPS[EOS]
    assert not setup.calls
