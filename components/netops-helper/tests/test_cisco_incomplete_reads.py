"""Damaged Cisco rows must stay visible without invalidating unrelated records."""

import pytest

from netops_helper import engine
from test_cdp_real_output import CASES, REAL
from test_cisco_operational import DOC, IOS, NX, setup_read
from test_ios_ports_router_ports import doc, real, transport
from test_ios_router_diagnostics_diagnostics import capture, invoke
from test_ios_routing_router_routing import fixture as routing, gateway, read
from test_log_cisco_unparsed import NXOS_LOG, device, nxos_read
from test_nxos_forwarding_path_nxos_path import nexus
from test_nxos_routing_routing import fixture as nxos_capture
from test_xe_health_ios_xe_health import LOG, log_window, public, read as xe_read


def unparsed(result, count, fragment):
    assert result["status"] == "unparsed"
    assert not result["coverage"]["complete"]
    assert len(result["records"]) == count
    assert any(fragment in row["text"] for row in result["unparsed"])


@pytest.mark.parametrize("old,bad,field", [
    ("IP address: 203.0.113.55", "IP address: 203.0.113.999", "management_ip"),
    ("Interface: GigabitEthernet0/0,", "Interface: unknown,", "local_port"),
])
def test_bad_cdp_field(monkeypatch, old, bad, field):
    profile, firmware, count, first = next(case for case in CASES if case[0] == IOS)
    body = (REAL / profile / firmware / "cdp_neighbors.txt").read_text().replace(old, bad)
    command = "show cdp neighbors detail"
    auth, calls = setup_read(monkeypatch, profile, "cdp_neighbors", command, body)
    result = engine.switch_read(auth, "cdp_neighbor")
    unparsed(result, count, bad)
    assert result["records"][0]["neighbor"] == first[1]
    assert result["records"][0][field] is None
    assert calls == ["show version", command]


@pytest.mark.parametrize("old,bad", [
    ("2001:db8:3::2/48", "2001:db8:3::2/129"),
    ("fe80::11", "fe80:::11"),
])
def test_bad_ipv6_route(tmp_path, monkeypatch, old, bad):
    body = routing("docs:ipv6_route_table").replace(old, bad, 1)
    command = "show ipv6 route"
    contracts, proxy, calls = gateway(tmp_path, monkeypatch, {command: body})
    result = read(contracts, proxy, "ipv6_route_table", {})
    unparsed(result["normalized"], 8, bad)
    assert all(row["protocol"] != "bgp" for row in result["normalized"]["records"])
    assert calls == ["show version", command]


def test_invalid_interface_prefix(tmp_path, monkeypatch):
    body = routing("live:ip_interface").replace("192.0.2.1/24", "192.0.2.1/33")
    port = "GigabitEthernet0/1.10"
    command = "show ip interface " + port
    contracts, proxy, calls = gateway(tmp_path, monkeypatch, {command: body})
    result = read(contracts, proxy, "ip_interface_details", {"interface": port})
    unparsed(result["normalized"], 0, "192.0.2.1/33")
    assert calls == ["show version", command]


def test_bad_ospfv3_continuation(monkeypatch):
    body = nxos_capture("vendor/ospfv3_neighbors.out").replace("fe80::10", "fe80:::10")
    command = "show ipv6 ospfv3 neighbors"
    auth, calls = setup_read(monkeypatch, NX, "ospfv3_neighbors", command, body)
    result = engine.switch_read(auth, "ospf_neighbor", address_family="ipv6")
    unparsed(result, 0, "fe80:::10")
    assert "FULL/DR" in result["unparsed"][0]["text"]
    assert calls == ["show version", command]


def test_bad_nd_address_preserves_wrapped_neighbor(monkeypatch):
    body = (DOC / "nxos-nd.out").read_text().replace("2001:db8:3::2", "2001:db8:3:::2")
    command = "show ipv6 icmp adjacency"
    auth, calls = setup_read(monkeypatch, NX, "ipv6_nd_state", command, body)
    result = engine.switch_read(auth, "nd_neighbor")
    unparsed(result, 1, "2001:db8:3:::2")
    assert result["records"][0]["ip"] == "fe80::3"
    assert calls == ["show version", command]


def test_unknown_stp_port(monkeypatch):
    port = "GigabitEthernet0/0"
    command = "show spanning-tree interface " + port + " detail"
    body = real("stp_interface_detail_gi00").replace(port, "unknown")
    auth, calls = transport(monkeypatch, {command: body}, inventory={"interfaces": (port,)})
    result = engine.switch_read(auth, "stp_port_counters", interface=port)
    unparsed(result, 0, "(unknown)")
    assert calls == ["show version", command]


def test_invalid_poe_port_cannot_report_faults(monkeypatch):
    port = "GigabitEthernet0/0/0"
    command = "show power inline " + port + " detail"
    body = doc("power_inline_detail").replace("Gi0/0/0", "Gi?")
    body = body.replace("Operational status: on", "Operational status: power-deny")
    auth, calls = transport(monkeypatch, {command: body})
    result = engine.ssh_read(auth, IOS, "power_inline_detail", {"interface": port}, 0, 48000)
    unparsed(result["normalized"], 0, "Gi?")
    assert result["poe"]["warning"] == "answer_for_another_interface"
    assert not result["poe"]["complete"] and not result["poe"]["faults"]
    assert calls == ["show version", command]


@pytest.mark.parametrize("query,old,bad,count", [
    ("nat_translations", ":1220", ":65536", 2),
    ("ikev1_sa", "QM_IDLE", "QM-INVALID", 1),
    ("ikev2_sa", "203.0.113.2/500", "203.0.113.999/500", 0),
])
def test_damaged_diagnostic_row(invoke, query, old, bad, count):
    # invoke checks the entire command sequence at the SSH boundary.
    body = capture("vendor", query).replace(old, bad, 1)
    result = invoke("iosv", query, body)
    assert result["status"] == ("incomplete" if count else "unparsed")
    assert not result["complete"]
    assert bad in result["untrusted_device_output"]
    data = result["normalized"]
    assert not data["coverage"]["complete"] and data["unparsed"]
    assert len(data["records"]) == count


def test_impossible_log_date_is_not_selected(device):
    event = "2026 Nov 31 06:59:40 host01 %ETHPORT-3-IF_DOWN_LINK_FAILURE: Interface Ethernet1/3 is down"
    result = nxos_read(device, event + "\n", {"severity": "errors"})
    assert not result["complete"]
    assert event in result["log_history"]["unparsed_lines_text"]
    assert event not in result["untrusted_device_output"]
    assert device.calls == ["show version", NXOS_LOG]


def test_invalid_clock_cannot_supply_a_log_year(public):
    answers, calls, _, _ = public
    answers["show clock"] = "23:30:00.000 UTC Thu Nov 31 2026\n"
    event = "Nov 19 22:00:00: %SYS-5-RESTART: System restarted"
    answers[LOG] = f"Log Buffer (4096 bytes):\n{event}\n"
    result = xe_read(public, "log_history", log_window(), admin=True)
    history = result["log_history"]
    assert not result["complete"] and history["status"] == "incomplete"
    assert history["selected_messages"] == 0
    assert history["unparsed_lines_text"] == [event]
    assert calls == ["show version", "show clock", LOG]


def test_unattributed_temperature_is_not_a_port_reading(monkeypatch):
    port = "GigabitEthernet1/1/1"
    command = "show interfaces " + port + " transceiver detail"
    body = doc("interface_transceiver").replace("Gi1/1/1  29.9", "Gi?  29.9")
    auth, calls = transport(monkeypatch, {command: body})
    result = engine.ssh_read(auth, IOS, "interface_transceiver", {"interface": port}, 0, 48000)
    summary = result["optics"]
    assert summary["state"] == "partial"
    assert summary["readings"]["temperature"]["value"] is None
    assert summary["readings"]["voltage"]["value"] == 3.28
    assert "Gi?" in summary["unparsed"][0]["text"]
    assert calls == ["show version", command]


@pytest.mark.parametrize("bad_source", ["route_lookup", "forwarding_ipv4_route"])
def test_unusable_path_evidence(nexus, bad_source):
    run, calls = nexus
    fib = "show forwarding ipv4 route"
    bad_fib = ("slot  1\nIPv4 routes for table default/base\n"
               "Prefix | Next-hop | Interface | Labels | Partial Install\n"
               "203.0.113.1/32 198.51.100.999 Vlan10\n")
    bad_route = bad_source == "route_lookup"

    def route(text):
        return text.replace("203.0.113.1/32", "203.0.113.1/33") if bad_route else text

    result = run(modify_rib=route, answers={fib: (0, bad_fib)},
                 omit=("forwarding_ipv4_route",) if bad_route else ())
    assert result["verdict"] == "incomplete"
    assert {"source": bad_source, "reason": "unparsed"} in result["missing"]
    assert bad_source not in result["findings"]
    assert result["rib_status"] == ("unknown" if bad_route else "route_observed")
    # Only a usable route justifies an ARP lookup. Independent port checks still run.
    commands = ["show interface Ethernet1/2", "show ip route 203.0.113.1",
                "show spanning-tree interface Ethernet1/2 detail", "show lldp neighbors interface Ethernet1/2 detail"]
    if not bad_route:
        commands.append(fib)
    commands.append("show ip access-lists summary")
    if not bad_route:
        commands.append("show ip arp")
    assert calls == ["show version", *(item for cmd in commands for item in ("show version", cmd))]
