"""Replay Cisco observations through the Helper MCP and the private snapshot store."""

import pytest

from history_support import HOST_KEY_PIN, history, structured  # noqa: F401
from netops_helper import tables
from netops_helper.history import store
from test_cisco_qualification import body
from test_proxy_contracts import _device, _egress


@pytest.mark.parametrize("profile,model,switch", [
    ("cisco_ios", "iosv", False),
    ("cisco_ios", "iosvl2", True),
    ("cisco_xe", "iol-xe", False),
    ("cisco_xe", "iol-l2-xe", True),
    ("cisco_nxos", "nxos", True),
])
def test_cisco_history_feeds_topology_and_clients(history, profile, model, switch):
    alias, address = "switch-a" if switch else "router-a", "192.0.2.10"
    queries = {"version": ("show version", "identity"),
               "lldp_neighbors": ("show lldp neighbors detail", "lldp"),
               "arp_table": ("show ip arp", "arp")}
    if switch:
        interface_command = "show interface status" if profile == "cisco_nxos" else "show interfaces status"
        queries.update(interfaces=(interface_command, "interface-status"),
                       mac_table=("show mac address-table", "mac"))
    else:
        queries["ip_interfaces"] = ("show ip interface brief", "interface-brief")
    device = _device({
        "ssh_platform": profile, "account_role": "read-only", "enabled_queries": list(queries),
        "device_types": ["switch" if switch else "router"],
        "egress": dict(_egress(), addresses=[address], tcp_ports=[22]),
    }, platform=profile)
    device.update(name=alias, address=address, credential="reader-1", host_key_fingerprint=HOST_KEY_PIN)
    history.configure(device)

    def measured_reply(capture):
        text = body(f"{model}-{capture}")

        def reply():
            history.clock.advance(1)
            return 0, text

        return reply

    history.answers.update({command: measured_reply(capture) for command, capture in queries.values()})
    selected = {"targets": [alias]}
    kinds = ["interface", "arp4", "lldp"] + (["mac"] if switch else [])
    captured = structured(history.call("history_capture", {**selected, "kinds": kinds}))
    assert captured["status"] == "complete", captured
    units = {unit["kind"]: unit for unit in captured["devices"][0]["units"]}
    assert set(units) == set(kinds)
    assert all(unit["status"] == "ok" and unit["row_count"] for unit in units.values()), units

    history.calls.clear()
    topology = structured(history.call("topology", {**selected, "source": "snapshot", "max_age_seconds": 3 * 86400}))
    assert topology["unknown_neighbors"], topology
    if profile == "cisco_nxos":
        assert {neighbor["local_port"] for neighbor in topology["unknown_neighbors"]} == {"mgmt0"}
    clients = structured(history.call("client_inventory", {**selected, "as_of": store.utc_text(history.clock.now)}))
    assert clients["clients"]
    if switch:
        assert any(item["kind"] == "mac" and item["state"] == "used" for item in clients["coverage"])
    else:
        assert any(client["ips"] for client in clients["clients"])
    assert history.calls == []


def test_iol_l2_vlan_and_lag_cli_replay():
    vlan = tables.parse("cisco_xe", "vlan", "vlans", body("iol-l2-xe-vlan"))
    assert vlan["status"] == "ok" and len(vlan["records"]) == 8
    assert next(row["ports"] for row in vlan["records"] if row["vlan_id"] == 10) == ["Ethernet2/3"]
    trunks = tables.parse("cisco_xe", "port_vlan", "interfaces_trunk", body("iol-l2-xe-trunk"))
    assert trunks["status"] in {"ok", "empty"}
    lag = tables.parse("cisco_xe", "lag", "lag_summary", body("iol-l2-xe-lag"))
    assert lag["status"] == "empty" and lag["records"] == []


def test_nxos_scoped_lldp_empty_is_distinct_from_management_neighbor():
    whole = tables.parse("cisco_nxos", "lldp_neighbor", "lldp_neighbors", body("nxos-lldp"))
    assert whole["status"] == "ok"
    assert [row["local_port"] for row in whole["records"]] == ["mgmt0"]
    port = tables.parse("cisco_nxos", "lldp_neighbor", "lldp_neighbor_interface", body("nxos-lldp-data-1"),
                        command="show lldp neighbors interface Ethernet1/1 detail", rc=244)
    assert port["status"] == "empty" and port["records"] == []


def test_iosv_bgp_replay_matches_established_peer():
    result = tables.parse("cisco_ios", "bgp_peer", "bgp_summary", body("iosv-bgp"))
    assert result["status"] == "ok"
    peer, = result["records"]
    assert peer["state"] == "Established" and peer["prefixes"] == 2
