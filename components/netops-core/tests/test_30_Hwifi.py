"""Cisco wireless reads, host services and the shared endpoint lookup without activation."""

import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import plugins, registry
from netops_core.api import Family
from netops_core.read.normalization import IdentityError

NAMES = """
engine_locate___locate_endpoint_correlate
locate__ARP_LISTS_OWN
locate__c9800_reader
locate__family
locate__run
locate__run__enrolled_peer
locate__run__may_own
locate_wifi___locate_cli_ap
locate_wifi__run
triage_wifi__c9800_ha
triage_wifi__c9800_identity
triage_wifi__c9800_read
triage_wifi__run_c9800
wifi_parse___C9800_PSK_COUNTER
wifi_parse___XE_AP_EXTENDED_HEADER
wifi_parse___XE_AP_EXTENDED_ROW
wifi_parse___XE_AP_JOIN_HEADER
wifi_parse___XE_AP_JOIN_MAC
wifi_parse___XE_AP_JOIN_SPLIT
wifi_parse___XE_MAC
wifi_parse___XE_SEPARATOR
wifi_parse___XE_TABLES
wifi_parse___c9800_client_detail
wifi_parse___c9800_counters
wifi_parse___c9800_exclusion_row
wifi_parse___c9800_load
wifi_parse___c9800_policy_profile_row
wifi_parse___c9800_redundancy
wifi_parse___c9800_rows
wifi_parse___c9800_tag_detail
wifi_parse__c9800_ap
wifi_parse__c9800_preserve_numeric_counters
wifi_parse__summarize_c9800
""".split()
MAC = "00:00:5e:00:53:01"
AP = "00:00:5e:00:53:02"
ROOT = "netops_core.plugins.cs."


def _isolated():
    layer = registry.layer(Family.CISCO, "read.hwifi")
    assert ROOT + "identity.c9800" not in sys.modules
    assert ROOT + "read.hdiag" not in sys.modules
    assert ROOT + "read.family_cisco_locate" not in sys.modules
    grammar = registry.layer(Family.CISCO, "identity.c9800")
    for name in NAMES:
        assert getattr(layer, name) is not None, name
    assert layer.wifi_parse___XE_MAC == grammar.MAC
    assert layer.wifi_parse__summarize_c9800("c9800_clients", "Number of Clients: 0") == {
        "complete": True, "status": "ok", "records": [], "reported_count": 0}
    assert not layer.wifi_parse__summarize_c9800("c9800_clients", "Number of Clients: 0\n--More--")["complete"]
    assert layer.wifi_parse__c9800_ap({"ap_name": "a"}, [{"name": "a"}, {"name": "a"}]) is None
    assert not any(n.startswith(("netops_helper", "netops_admin", "netops_auditor")) for n in sys.modules)
    assert not {n for n in sys.modules if n.startswith("netops_core.plugins.") and not (n + ".").startswith(ROOT)}
    assert not plugins._ROLES and "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
    assert "cs" in plugins.PACKAGE_NAMES


def test_isolated_layer():
    subprocess.run([sys.executable, "-B", __file__], check=True, timeout=120)


def test_triage_services(monkeypatch):
    from netops_helper import plugin_host, triage_wifi, wifi_parse

    layer = registry.layer(Family.CISCO, "read.hwifi")
    monkeypatch.setattr(layer, "_normalization", None, raising=False)
    grammar = registry.layer(Family.CISCO, "identity.c9800")
    diag = registry.layer(Family.CISCO, "read.hdiag")
    monkeypatch.setattr(diag, "triage_health__C9800_HA_QUERIES", ("first", "second"), raising=False)
    ha = Mock(return_value={"ok": False, "reason": "denied"})
    result = triage_wifi.c9800_ha(ha, "unknown")
    assert ha.call_args_list == [call("first"), call("second")]
    assert result["missing"][:2] == [{"step": q, "reason": "denied"} for q in ("first", "second")]
    assert triage_wifi.c9800_read is layer.triage_wifi__c9800_read
    assert wifi_parse.summarize_c9800 is layer.wifi_parse__summarize_c9800
    assert wifi_parse.c9800_ap is layer.wifi_parse__c9800_ap

    version = "Cisco IOS Software, C9800 Software"
    identity = Mock(return_value={"os_version": grammar.DOCUMENTED_RELEASES[0], "model": "controller"})
    host = SimpleNamespace(normalization=SimpleNamespace(parse_identity=identity))
    monkeypatch.setattr(plugin_host, "host", lambda: host)
    read = Mock(side_effect=[{"ok": True, "text": version, "content_sha256": "source"},
                             {"ok": False}, {"ok": False}, {"ok": False}])
    result = triage_wifi.run_c9800(read, MAC, "controller", summary=True)
    identity.assert_called_once_with("cisco_xe", version)
    assert read.call_args_list == [call("version", None), call("c9800_client_detail", {"mac": MAC}),
                                   call("c9800_client_stats", None), call("c9800_aps", None)]
    assert result["verdict"] == "incomplete" and "controller_statistics" not in result
    assert result["sources"] == [{"query": "version", "content_sha256": "source"}]
    identity.side_effect = IdentityError("identity_unparsed")
    assert triage_wifi.c9800_identity(lambda *_: {"ok": True, "text": version}, "wireless") is None


def _target(profile, *queries):
    return SimpleNamespace(alias=profile, host=profile, port=22, ssh_platform=profile, device_types=(),
                           enabled_queries=queries, fortios_rest_token=True, fortios_rest_certificate_sha256=True)


@pytest.mark.parametrize("endpoint", [MAC, "client.example"])
def test_engine_reader_order_and_arguments(monkeypatch, endpoint):
    from netops_helper import engine, engine_locate, locate, locate_wifi, plugin_host

    readers = registry.layer(Family.CISCO, "read.family_cisco_locate")
    auths = [_target("cisco_xe", "c9800_clients")]
    host, steps = object(), []
    client, port, ruckus = Mock(), Mock(), Mock()

    def make_ruckus(*args):
        steps.append(("ruckus", args))
        return ruckus

    def make_client(*args, **kw):
        steps.append(("client", args, kw))
        return client

    def make_port(*args, **kw):
        steps.append(("port", args, kw))
        return port

    monkeypatch.setattr(plugin_host, "host", lambda: host)
    monkeypatch.setattr(locate.family("ruckus_unleashed"), "client_reader", make_ruckus)
    monkeypatch.setattr(readers, "client_reader", make_client, raising=False)
    monkeypatch.setattr(readers, "port_reader", make_port, raising=False)
    resolved = {"resolution": {"mac": MAC, "ip": "192.0.2.1"}, "missing": []}
    resolve = Mock(return_value=resolved)
    monkeypatch.setattr(locate, "resolve_name", resolve)
    run = Mock(return_value={"ok": True})
    monkeypatch.setattr(locate_wifi, "run", run)
    monkeypatch.setattr(engine_locate.core_sources, "with_resolution", lambda result, *_: result)
    assert engine_locate._locate_endpoint_run(auths, endpoint) == {"ok": True}
    assert [step[0] for step in steps] == ["ruckus", "client", "port"]
    _, serialized, device, limit = steps[0][1]
    assert steps[0][1][0] is engine and limit is locate.LimitReached
    assert steps[1][1] == (engine, serialized, device, {})
    assert steps[2][1][:2] == (engine, auths) and steps[2][1][2].__name__ == "locate_endpoint_read"
    assert steps[1][2] == steps[2][2] == {"host": host, "LimitReached": limit}
    assert run.call_args.args[:2] == (auths, MAC)
    options = {"ruckus": ruckus, "c9800": client, "c9800_port": port}
    if endpoint != MAC:
        assert resolve.call_args.args[:3] == (auths, endpoint, run.call_args.args[2])
        options["expected_ip"] = resolved["resolution"]["ip"]
    assert run.call_args.kwargs == options


@pytest.mark.parametrize("profile", ["fortinet", "ruckus_unleashed", "cisco_xe"])
def test_controller_order_budget_and_port(profile):
    from netops_helper import locate, locate_wifi

    auths = [_target("cisco_xe", "c9800_clients"), _target("ruckus_unleashed", "clients", "access_points"),
             _target("fortinet")]
    budget = locate.Budget()
    steps = []
    edge = {"edge": True, "vantage": "switch", "port": "p", "requested_vlan_membership": {"tagging": "tagged"}}

    def reader(auth, mac, ip):
        budget.take()
        steps.append(auth.alias)
        assert (mac, ip) == (MAC, None)
        row = {"mac": mac, "radio": 0, "vlan_id": 5, "ap_detail": {"local_addr": "192.0.2.2"},
               "ap": {"mac": AP}, "locally_switched": False}
        return {"ok": True, "records": [row] if profile == auth.alias else []}

    def wired(endpoint, progress, **options):
        steps.append("wired")
        assert endpoint == ("192.0.2.2" if profile == "fortinet" else AP)
        assert options.get("port_vlan_id") == (5 if profile == "ruckus_unleashed" else None)
        assert options["ap_backhaul"] and options["client_mac"] == MAC
        return {"verdict": "located", "findings": [edge], "missing": [], "coverage": {"unfinished_targets": []}}

    health = Mock(return_value={"poe": {"complete": False, "status": "unsupported"}})
    result = locate_wifi.run(auths, MAC, budget, wired, reader, ruckus=reader, c9800=reader, c9800_port=health)
    assert steps == ["fortinet", "ruckus_unleashed", "cisco_xe", "wired"]
    assert result["reads"] == 3 and result["limits"]["reads"] == locate.MAX_READS
    if profile == "cisco_xe":
        health.assert_called_once_with(edge)
        assert result["wireless"]["ap_port"]["diagnostics"] is health.return_value
        assert result["missing"] == [{"vantage": "switch", "table": "poe", "reason": "unsupported", "port": "p"}]
    else:
        health.assert_not_called()
        assert result["verdict"] == "located"


def test_wired_profile_and_controller_exclusions():
    from netops_helper import locate

    layer = registry.layer(Family.CISCO, "read.hwifi")
    assert locate.ARP_LISTS_OWN is layer.locate__ARP_LISTS_OWN
    for platform in ("cisco_ios", "cisco_xe", "cisco_nxos"):
        target = _target(platform, "arp_table", "ip_interfaces", "c9800_clients")
        assert locate.c9800_reader(target) == (platform == "cisco_xe")
        assert layer.locate__run__enrolled_peer(target) == (platform == "cisco_xe")
        assert layer.locate__run(target) == (platform != "cisco_xe")
        target.device_types = ("router",)
        read = Mock(return_value={"status": "empty", "captured_at": None, "sources": [], "coverage": {}, "records": []})
        locate.run([target], "192.0.2.1", read)
        tables = [c.args[1] for c in read.call_args_list]
        assert tables == (["neighbor_l3", "ip_interface"] if platform == "cisco_nxos" else ["neighbor_l3"])
    assert not locate.c9800_reader(_target("cisco_xe"))


@pytest.mark.parametrize("enabled", [False, True])
def test_untyped_controller_is_excluded_from_wired_peers(enabled):
    from netops_helper import locate

    switch = _target("cisco_ios", "mac_table")
    switch.device_types = ("switch",)
    peer = _target("cisco_xe", "c9800_clients" if enabled else "version")
    tables = {"mac_entry": [{"port": "Gi1/0/1", "mac": MAC, "vlan_id": 5}],
              "lldp_neighbor": [{"local_port": "Gi1/0/1", "neighbor": peer.alias, "capabilities": "B, R"}]}

    def read(auth, table, *_):
        return {"status": "ok", "captured_at": None, "sources": [], "coverage": {}, "records": tables[table]}

    result = locate.run([switch, peer], MAC, read)
    reasons = [gap["reason"] for gap in result["missing"]]
    assert ("device_type_not_declared" in reasons) == (not enabled)
    assert ("edge_beyond_enrolled_targets" if enabled else "endpoint_not_seen_on_neighbor_target") in reasons


def test_controller_budget_exhaustion_and_wired_fallback():
    from netops_helper import locate, locate_wifi

    auth = _target("cisco_xe", "c9800_clients")
    budget = locate.Budget()
    budget.reads = locate.MAX_READS
    wired = Mock(return_value={"missing": [], "vantage": [], "coverage": {"unfinished_targets": []},
                               "verdict": "not_found_in_checked_data"})
    result = locate_wifi.run([auth], MAC, budget, wired, None, c9800=lambda *_: budget.take())
    wired.assert_called_once()
    assert wired.call_args.args[0] == MAC
    assert result["verdict"] == "incomplete"
    assert result["missing"] == [{"vantage": auth.alias, "table": "budget", "reason": "read_limit"}]
    assert result["wireless"]["controllers_failed"] == [auth.alias]


if __name__ == "__main__":
    _isolated()
