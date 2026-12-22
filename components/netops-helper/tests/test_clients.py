"""H5 through the Helper bridge, real parser, snapshot writer and store admission."""

import asyncio
import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import validate

from history_support import EXOS_ANSWERS, FIXTURES, exos, fortigate, history, structured, error  # noqa: F401
from netops_helper import server
from support.wifi_plugin import patch_get
from netops_helper.clients import oui, report as client_report
from netops_helper.history import kinds, store
from test_history_capture import _multi_vdom_replay, stored
from test_wireless_inventory_ruckus import AP_MAC, CLIENT_MAC, fixture as ruckus_capture, unleashed

DOUBLE = "00:00:5e:00:53:18"
FDB = EXOS_ANSWERS["show fdb"][1]
DHCP = FIXTURES / "real/fortinet/fortigate60f_7.6.8_dhcp_dns/captures.json"
DEVICES = FIXTURES / "real/fortinet/fortigate80f_8.0.2_build0251/firewall_inventory_20261117/captures.json"
EXOS_LAG = FIXTURES / "real/exos/x435-8p-4s_33.7.1.6/captures_20261110_final/lag_summary.txt"


def capture(history, *kinds, **arguments):
    return structured(history.call("history_capture", {"kinds": list(kinds), **arguments}))


def inventory(history, **arguments):
    history.calls.clear()
    snapshot = structured(history.call("client_inventory", {"as_of": store.utc_text(history.clock.now), **arguments}))
    assert history.calls == []
    return snapshot


def wiring(report):
    return {row["kind"]: row for row in report["coverage"]}


@pytest.mark.parametrize(("model", "fdb_rows", "client_count"), [("exos-vm", 12, 9), ("x440g2", 35, 31)])
def test_exos_client_inventory_replays_the_forwarding_table(history, model, fdb_rows, client_count):
    history.configure(exos("switch-a", 10))
    fixture = FIXTURES / "real/exos/history-topology-20261127" / f"{model}-fdb.out"
    history.answers["show fdb"] = (0, fixture.read_text())

    result = capture(history, "mac")
    unit, = result["devices"][0]["units"]
    assert (unit["status"], unit["row_count"]) == ("ok", fdb_rows), result
    report = inventory(history, max_bytes=48_000)
    assert wiring(report)["mac"]["state"] == "used"
    assert len(report["clients"]) == client_count
    assert all(client["currently_attached"] is True for client in report["clients"])


def test_vlan_filter_keeps_mac_attributes_and_earliest_observation(history):
    history.configure(exos("switch", 10))
    # Derived: the real X435 ARP table associates its first row with the EXOS-VM's dual-VLAN MAC.
    arp = (FIXTURES / "real/exos/x435-8p-4s_33.7.1.6/arp_table.txt").read_text()
    history.answers["show iparp"] = (0, arp.replace("00:00:5e:00:53:01", DOUBLE, 1))
    capture(history, "mac", "arp4", "lldp")
    report = inventory(history, mac=DOUBLE)
    tools = asyncio.run(history.bridge.tools(server.mcp))
    schema = next(tool["outputSchema"] for tool in tools if tool["name"] == "client_inventory")
    validate(report, schema)
    first, = report["clients"]
    assert {row["vlan_id"] for row in first["attachments"]} == {10, 20}
    assert first["currently_attached"] is True
    assert {row["kind"] for row in first["attachments"]} == {"unknown"}  # No LAG snapshot.
    assert first["ips"] and all(item["interface"] for item in first["ips"])
    history.clock.advance(600)
    capture(history, "mac")
    filtered = inventory(history, mac=DOUBLE, vlan_id=20)["clients"][0]
    assert [row["vlan_id"] for row in filtered["attachments"]] == [20]
    assert filtered["ips"] == first["ips"]
    assert filtered["first_seen_at"] == first["first_seen_at"] < filtered["last_seen_at"]

    history.clock.advance(600)
    capture(history, "arp4")
    refreshed, = inventory(history, mac=DOUBLE)["clients"]
    assert refreshed["ips"][0]["observed_at"] > filtered["last_seen_at"]
    assert refreshed["last_seen_at"] == filtered["last_seen_at"]


def test_all_presence_coverage_and_absence_after_an_incomplete_attempt(history):
    history.configure(exos("first", 10), exos("second", 11))
    capture(history, "mac", targets=["first"])
    report = inventory(history, mac=DOUBLE)
    assert report["status"] == "partial"
    present = {row["target"]: row for row in report["coverage"] if row["kind"] == "mac"}
    assert present["first"]["state"] == "used"
    assert present["second"]["state"] == "missing" and present["second"]["reason"] == "no_snapshot"

    # Derived: the measured EXOS table with a different learned MAC in both VLANs.
    history.clock.advance(600)
    history.answers["show fdb"] = (0, FDB.replace(DOUBLE, "00:00:5e:00:53:28"))
    capture(history, "mac")
    report = inventory(history, mac=DOUBLE)
    assert report["status"] == "complete"
    client, = report["clients"]
    assert client["currently_attached"] is False
    assert all(item["currently_attached"] is False for item in client["attachments"])

    history.clock.advance(600)
    history.answers["show fdb"] = (0, "Unrecognized continuation of the FDB\n")
    capture(history, "mac", targets=["second"])
    report = inventory(history, mac=DOUBLE)
    assert report["status"] == "partial"
    client, = report["clients"]
    assert client["currently_attached"] == "unknown"
    assert all(item["currently_attached"] == "unknown" for item in client["attachments"])


def test_empty_mac_does_not_prove_absence(history):
    history.configure(exos("switch", 10))
    capture(history, "mac")
    history.clock.advance(600)
    # Derived: an EXOS FDB with its original framing and zero learned entries.
    lines = [line for line in FDB.splitlines() if not line.startswith("00:00:5e:")]
    text = "\n".join(lines).replace("Total: 7 Static: 1  Perm: 1  Dyn: 6", "Total: 0 Static: 0  Perm: 0  Dyn: 0")
    history.answers["show fdb"] = (0, text)
    device, = capture(history, "mac")["devices"]
    assert device["units"][0]["status"] == "empty", device
    report = inventory(history, mac=DOUBLE)
    assert wiring(report)["mac"]["reason"] == "empty_source"
    assert report["clients"][0]["currently_attached"] == "unknown"


def test_complete_mac_coverage_does_not_claim_absence_for_an_arp_only_client(history):
    history.configure(exos("switch", 10))
    arp = (FIXTURES / "real/exos/x435-8p-4s_33.7.1.6/arp_table.txt").read_text()
    mac = "00:00:5e:00:53:fe"
    history.answers["show iparp"] = (0, arp.replace("00:00:5e:00:53:01", mac, 1))
    capture(history, "mac", "arp4")
    report = inventory(history, mac=mac)
    assert report["status"] == "complete"
    client, = report["clients"]
    assert client["currently_attached"] == "unknown" and client["attachments"] == []
    assert client["last_seen_at"] is None


def test_median_freshness_and_time_aligned_link_sources(history):
    history.configure(exos("switch", 10))
    history.answers["show sharing"] = (0, EXOS_LAG.read_text())
    capture(history, "mac", "lldp", "lag")
    history.clock.advance(1800)
    assert wiring(inventory(history))["mac"]["state"] == "used"
    history.clock.advance(1)
    assert wiring(inventory(history))["mac"]["state"] == "stale"

    history.clock.advance(1200)
    for interval in (0, 300, 600):
        history.clock.advance(interval)
        capture(history, "mac")
    assert {item["kind"] for item in inventory(history, mac=DOUBLE)["clients"][0]["attachments"]} == {"unknown"}
    history.clock.advance(1200)
    assert wiring(inventory(history))["mac"]["state"] == "used"  # Median of 3001, 300, 600.
    history.clock.advance(1)
    assert wiring(inventory(history))["mac"]["state"] == "stale"


def test_logical_lag_and_member_are_uplinks(history):
    source = FIXTURES / "real/arista_eos/ceos_4.36.1F"
    from history_support import eos
    from netops_helper.query_catalog import READ_QUERIES

    profile = "arista_eos"
    device = eos("switch", 10, enabled=("version", "mac_table", "lldp_neighbors_detail", "lag_summary"))
    history.configure(device)
    names = {query: READ_QUERIES[profile][query].command for query in device["helper"]["enabled_queries"]}
    for query, command in names.items():
        file = "lldp_neighbors_detail_task81.txt" if query == "lldp_neighbors_detail" else f"{query}.txt"
        history.answers[command] = (0, (source / file).read_text())
    # Derived: the measured two-VLAN MAC is placed on the fixture's Po1 and its measured member Et6.
    answer = history.answers[names["mac_table"]][1]
    answer = answer.replace("10    0000.5e00.530a    DYNAMIC     Et2", "10    0000.5e00.530a    DYNAMIC     Po1")
    answer = answer.replace("20    0000.5e00.530a    DYNAMIC     Et2", "20    0000.5e00.530a    DYNAMIC     Et6")
    history.answers[names["mac_table"]] = (0, answer)
    result = capture(history, "mac", "lag", "lldp")
    report = inventory(history, mac="00:00:5e:00:53:0a")
    assert all(wiring(report)[kind]["state"] == "used" for kind in ("mac", "lag", "lldp")), (wiring(report), result["devices"])
    assert {row["kind"] for row in report["clients"][0]["attachments"]} == {"uplink"}


@pytest.mark.parametrize("persisted", (False, True))
def test_lag_member_with_unmeasured_state_does_not_become_edge(persisted):
    records = [{"name": "trunk1", "protocol": "lacp", "members": [
        {"port": "port1", "state": None}, {"port": "port2", "state": "bundled"}, "port3"]}]
    if persisted:
        records = kinds.project(kinds.KINDS["lag"], records)
    moment = 600
    mac = client_report.Source({"target": "gateway", "kind": "mac"})
    related = {
        ("gateway", None, "lldp"): client_report.Source({"kind": "lldp"}, link_times=[moment],
                                                       link_ports=[{}]),
        ("gateway", None, "lag"): client_report.Source({"kind": "lag"}, link_times=[moment],
            link_ports=[client_report._links("lag", {"rows": records})]),
    }
    assert client_report._link_kind(mac, "port1", related, moment) == "unknown"
    for port in ("trunk1", "port2", "port3"):
        assert client_report._link_kind(mac, port, related, moment) == "uplink"
    assert client_report._link_kind(mac, "port4", related, moment) == "edge"
    records[0]["members"].append("{'port': 'port4', 'state': ")
    related[("gateway", None, "lag")].link_ports = [client_report._links("lag", {"rows": records})]
    assert client_report._link_kind(mac, "port4", related, moment) == "unknown"
    assert client_report._link_kind(mac, "port3", related, moment) == "uplink"


@pytest.mark.parametrize("gap", (False, True))
def test_new_requires_a_continuous_baseline_and_an_old_client_stays_known(history, gap):
    history.configure(exos("switch", 10))
    old = "00:00:5e:00:53:04"
    new = "00:00:5e:00:53:28"
    capture(history, "mac")
    since = store.utc_text(history.clock.now + 300)
    history.clock.advance(600)
    history.answers["show fdb"] = (0, "Unrecognized FDB\n" if gap else FDB)
    capture(history, "mac")
    history.clock.advance(600)
    # Derived: one client joined since the baseline and a previously known client is present again.
    history.answers["show fdb"] = (0, FDB.replace(DOUBLE, new))
    capture(history, "mac")
    report = inventory(history, new_since=since)
    clients = {row["mac"]: row for row in report["clients"]}
    assert clients[old]["new"] is False
    assert clients[new]["new"] == ("unknown" if gap else True)


def test_pagination_pins_as_of_and_refuses_an_authorization_change(history):
    history.configure(exos("switch", 10))
    capture(history, "mac", "arp4")
    first = inventory(history, limit=2)
    limits = {"as_of": first["as_of"], "selection_sha256": first["selection_sha256"],
              "offset": first["next_offset"], "limit": 2}
    assert first["next_offset"] == 2
    assert "selection_sha256" in error(history.call("client_inventory", {"offset": 2}))
    history.clock.advance(600)
    history.answers["show fdb"] = (0, FDB.replace(DOUBLE, "00:00:5e:00:53:28"))
    capture(history, "mac")
    second = structured(history.call("client_inventory", limits))
    assert first["coverage"] == second["coverage"] and first["total"] == second["total"]
    assert [row["mac"] for row in first["clients"]] < [row["mac"] for row in second["clients"]]

    device = exos("switch", 10)
    device["helper"]["enabled_queries"].remove("arp_table")
    history.configure(device)
    refused = structured(history.call("client_inventory", limits))
    assert refused["reason"] == "page_selection_changed" and "clients" not in refused


def test_store_budget_refuses_without_a_partial_client_list(history, monkeypatch):
    history.configure(exos("switch", 10))
    capture(history, "mac")
    reader = store.ReadBudget
    monkeypatch.setattr(store, "ReadBudget", lambda: reader(1))
    result = inventory(history)
    assert result["reason"] == "output_limit" and "clients" not in result


@pytest.mark.parametrize("generation_counters", [False, True])
def test_fortios_dhcp_and_user_devices_never_claim_presence_and_fields_are_minimal(history, generation_counters):
    device = fortigate("gateway", 10, serials=(), enabled=("system_status", "dhcp_leases", "user_devices"))
    device["helper"]["read_inventory"]["interfaces"] = ["fortilink", "internal"]
    history.configure(device)
    leases = json.loads(DHCP.read_text())
    history.fortinet["execute dhcp lease-list fortilink"] = leases["lease_list_fortilink"]
    history.fortinet["execute dhcp lease-list internal"] = leases["lease_list_internal_empty"]
    text = ((FIXTURES / "clients/fortigate60f-user-devices.txt").read_text() if generation_counters
            else json.loads(DEVICES.read_text())["user_devices"])
    # Derived: an extra recognized attribute line with a value omitted by the allowlist.
    history.fortinet["diagnose user device list"] = text + "  user 'private-test-user'  src dhcp\n"
    result = capture(history, "dhcp", "user_devices")
    assert [unit["status"] for unit in result["devices"][0]["units"]] == ["ok", "ok"], result
    records = stored(history.store)
    assert {source["parameters"]["interface"] for source in records["dhcp"][0]["source_scope"]
            if source["query"] == "dhcp_leases"} == {"fortilink", "internal"}
    assert set(records["user_devices"][0]["rows"][0]) == {"mac", "hostname", "interface", "seen_seconds_ago"}
    assert "private-test-user" not in json.dumps(records)
    history.clock.advance(7200)
    report = inventory(history, mac="00:00:5e:00:53:02", new_since="1h")
    client, = report["clients"]
    assert client["currently_attached"] == "unknown" and client["attachments"] == [] and client["new"] is False
    assert client["last_seen_at"] is None
    assert client["ips"][0]["source"] == "dhcp" and client["ips"][0]["interface"] == "fortilink"
    assert any(name["source"] == "user_devices" and name["historical"] for name in client["names"])

    device["helper"]["read_inventory"]["interfaces"] = ["fortilink"]
    history.configure(device)
    restricted, = inventory(history, mac="00:00:5e:00:53:02")["clients"]
    assert restricted["ips"] == []  # The previously read second interface is outside the current plan.


def test_fortios_user_devices_scope_is_unverified_with_multivdom(history, monkeypatch):
    replay = _multi_vdom_replay(monkeypatch, "511-A-noctx-status")
    history.configure(fortigate("gateway", 10, serials=(), enabled=("system_status", "user_devices"),
                                vdoms=("root",)))

    result = capture(history, "user_devices")
    unit, = result["devices"][0]["units"]
    assert result["status"] == "partial"
    assert (unit["status"], unit["reason"], unit["row_count"]) == ("failed", "vdom_unverified", 0)
    assert replay.sent == ["get system status"]
    attempt, = stored(history.store)["user_devices"]
    assert attempt["rows"] == []
    assert [item["reason"] for item in attempt["missing"]] == ["vdom_unverified"]


def test_fortios_wide_dhcp_lease_is_retained_in_client_history(history):
    device = fortigate("gateway", 10, serials=(), enabled=("system_status", "dhcp_leases"))
    device["helper"]["read_inventory"]["interfaces"] = ["internal"]
    history.configure(device)
    fixture = FIXTURES / "real/fortinet/fortinet_managed_20261127/dhcp-leases.out"
    history.fortinet["execute dhcp lease-list internal"] = fixture.read_text()
    result = capture(history, "dhcp")
    unit, = result["devices"][0]["units"]
    assert unit["status"] == "ok" and unit["row_count"] == 1
    assert stored(history.store)["dhcp"][0]["rows"][0]["hostname"] == "host15"
    client, = inventory(history)["clients"]
    assert client["mac"] == "00:00:5e:00:53:1a"
    assert [(item["ip"], item["source"], item["interface"]) for item in client["ips"]] == [
        ("203.0.113.236", "dhcp", "internal")]


def test_switch_read_fortios_dhcp_binding_uses_enrolled_interfaces(history):
    device = fortigate("gateway", 10, serials=(), enabled=("system_status", "dhcp_leases"))
    device["helper"]["read_inventory"]["interfaces"] = ["fortilink", "internal"]
    history.configure(device)
    leases = json.loads(DHCP.read_text())
    history.fortinet["execute dhcp lease-list fortilink"] = leases["lease_list_fortilink"]
    history.fortinet["execute dhcp lease-list internal"] = leases["lease_list_internal_empty"]
    args = {"target": "gateway", "table": "dhcp_binding"}

    result = structured(history.call("switch_read", args))
    assert result["ok"] and result["table"] == "dhcp_binding"
    lease, = result["records"]
    assert (lease["interface"], lease["mac"], lease["ip"]) == (
        "fortilink", "00:00:5e:00:53:02", "198.51.100.3")
    assert [command for _, command in history.calls if command.startswith("execute ")] == [
        "execute dhcp lease-list fortilink", "execute dhcp lease-list internal"]

    history.calls.clear()
    result = structured(history.call("switch_read", {**args, "interface": "fortilink", "ip": "198.51.100.4"}))
    assert result["ok"] and result["records"] == []
    assert [command for _, command in history.calls if command.startswith("execute ")] == [
        "execute dhcp lease-list fortilink"]

    history.calls.clear()
    refused = history.call("switch_read", {**args, "interface": "outside"})
    assert refused["isError"] and history.calls == []


def test_exos_dhcp_lease_reaches_inventory_through_an_enrolled_vlan(history):
    entry = exos("switch-a", 10, enabled=("version", "mac_table", "dhcp_server"))
    entry["helper"]["read_inventory"]["vlans"] = ["host01"]
    history.configure(entry)
    command = "show dhcp-server vlan host01"
    fixture = FIXTURES / "real/exos/history-topology-20261127/exos-vm-dhcp-active.out"
    history.answers[command] = (0, fixture.read_text())

    args = {"target": "switch-a", "table": "dhcp_binding"}
    assert history.call("switch_read", {**args, "interface": "outside"})["isError"]
    assert history.calls == []
    direct = structured(history.call("switch_read", {**args, "interface": "host01"}))
    assert direct["coverage"]["complete"]
    lease, = direct["records"]
    assert (lease["interface"], lease["ip"], lease["mac"], lease["lease_seconds"]) == (
        "host01", "192.0.2.10", "00:00:5e:00:53:01", 7156)

    capture = structured(history.call("history_capture", {"kinds": ["mac", "dhcp"], "targets": ["switch-a"]}))
    device, = capture["devices"]
    assert {unit["kind"]: unit["status"] for unit in device["units"]} == {"mac": "ok", "dhcp": "ok"}
    assert [read for _, read in history.calls if "dhcp-server" in read] == [command, command]

    result = structured(history.call("client_inventory", {"targets": ["switch-a"], "mac": lease["mac"]}))
    client, = result["clients"]
    assert any(row["source"] == "dhcp" and row["ip"] == lease["ip"] and row["interface"] == "host01"
               and row["lease_seconds"] == 7156 for row in client["ips"])

    history.answers[command] = (0, fixture.read_text().replace('VLAN "host01":', 'VLAN "outside":'))
    result = structured(history.call("switch_read", args))
    assert result["status"] == "incomplete" and not result["records"]


def test_ruckus_history_and_inventory_from_twelve_live_client_records(history, monkeypatch):
    alias = "controller"
    device = exos(alias, 10)
    device["platform"] = device["helper"]["ssh_platform"] = "ruckus_unleashed"
    device["helper"].update(account_role="admin-bounded", role_boundary="catalogue",
                            device_types=[], enabled_queries=["system_info", "clients"])
    device["legacy_ssh"] = "rsa-sha1"
    history.configure(device)
    capture_text = (FIXTURES / "real/ruckus_history_20261127/clients.out").read_text()
    sent = []
    unleashed(monkeypatch, [capture_text], sent)

    result = capture(history, "wifi_clients", targets=[alias])
    unit, = result["devices"][0]["units"]
    assert (unit["status"], unit["row_count"]) == ("ok", 12)
    assert sent.count("show current-active-clients all") == 1

    report = inventory(history, targets=[alias])
    assert report["status"] == "complete"
    assert report["total"] == len({row["mac"] for row in report["clients"]}) == 12
    assert all(row["currently_attached"] is True for row in report["clients"])


def test_ruckus_cli_capture_roaming_and_history(history, monkeypatch):
    device = exos("controller", 10)
    device["platform"] = device["helper"]["ssh_platform"] = "ruckus_unleashed"
    device["helper"]["account_role"] = "admin-bounded"
    device["helper"]["role_boundary"] = "catalogue"
    device["helper"]["device_types"] = []
    device["helper"]["enabled_queries"] = ["system_info", "clients"]
    device["legacy_ssh"] = "rsa-sha1"
    history.configure(device)
    first = ruckus_capture("show_current_active_clients_all.out")
    # Derived: replay the measured formatting with the AP MAC reassigned to a second synthetic AP.
    ap1 = AP_MAC
    ap2 = "00:00:5e:00:53:fe"
    sent = []
    unleashed(monkeypatch, [first, first.replace(ap1, ap2)], sent)
    result = capture(history, "wifi_clients")
    unit, = result["devices"][0]["units"]
    assert unit["status"] == "ok", result
    read, = unit["reads"]
    assert read["sessions"] == 2  # One PTY for system_info and one for the client list.
    history.clock.advance(600)
    capture(history, "wifi_clients")
    assert sent.count("show current-active-clients all") == 2
    assert set(stored(history.store)["wifi_clients"][0]["rows"][0]) == {"mac", "ap", "vlan_id", "ssid", "hostname"}
    report = inventory(history, mac=CLIENT_MAC)
    assert report["status"] == "complete"
    client, = report["clients"]
    assert client["currently_attached"] is True
    assert {row["ap"]: row["currently_attached"] for row in client["attachments"]} == {ap1: False, ap2: True}
    assert {row["kind"] for row in client["attachments"]} == {"wifi"}


def test_ieee_oui_resource_and_locally_administered_bit():
    entries, provenance = oui.assignments()
    data = Path(oui.__file__).parents[1] / "data"
    artifact, = data.glob("oui-ma-l-*.csv.gz")
    assert hashlib.sha256(artifact.read_bytes()).hexdigest() == provenance["sha256"]
    assert len(entries) == provenance["records"] and len(entries) > 30_000
    assigned = "00:00:5e:00:53:01"
    local = f"{int(assigned[:2], 16) | 0x02:02x}{assigned[2:]}"
    assert oui.vendor(local) == {"locally_administered": True, "vendor_source": None}
    assert oui.vendor(assigned)["vendor"]


def fortiap_rest(history, monkeypatch, *, enabled=("system_status",)):
    from netops_helper import proxy
    from netops_core.plugins.ft.read import wifi_rest

    device = fortigate("gateway", 10, serials=(), enabled=enabled)
    device["helper"].update(fortios_rest_credential="monitor", fortios_rest_certificate_sha256="c" * 64)
    device["helper"]["egress"]["tcp_ports"].append(443)
    history.configure(device)
    vault = json.loads(proxy.VAULT.read_text())
    vault["credentials"]["monitor"] = {"kind": "api-token", "login": None, "value": "synthetic-station-token"}
    proxy.VAULT.write_text(json.dumps(vault))
    get_calls = []

    def get(auth, path, **kwargs):
        name = "device_query" if path == wifi_rest.DEVICES else "monitor_wifi_" + path.rsplit("/", 1)[-1]
        get_calls.append(path)
        result = json.loads((FIXTURES / f"fortios_80f_802_wifi_rest_{name}.json").read_text())
        if name == "monitor_wifi_client":
            # Derived: the real pair uses VLAN 0, so assign two explicit VLANs to exercise filtering.
            for index, row in enumerate(result["results"], start=1):
                row["vlan_id"] = 10 * index
        return result

    patch_get(monkeypatch, get)
    return get_calls


def test_fortiap_rest_vlan_and_scope_evidence(history, monkeypatch):
    from netops_core.plugins.ft.read import wifi_rest

    get_calls = fortiap_rest(history, monkeypatch)
    response = capture(history, "wifi_clients")
    unit, = response["devices"][0]["units"]
    assert unit["status"] == "ok" and unit["row_count"] == 2
    assert get_calls == [wifi_rest.MONITOR + "client", wifi_rest.MONITOR + "managed_ap", wifi_rest.DEVICES]
    snap, = stored(history.store)["wifi_clients"]
    assert {row["transport"] for row in snap["source_scope"]} == {"https"}
    assert {row["data_scope"]["vdom"] for row in snap["source_scope"]} == {"root"}
    assert all(row["vlan_id"] is not None for row in snap["rows"])
    get_calls.clear()
    report = inventory(history, vlan_id=snap["rows"][0]["vlan_id"])
    assert not get_calls and report["clients"]
    assert all(item["vlan_id"] == snap["rows"][0]["vlan_id"]
               for row in report["clients"] for item in row["attachments"])


def test_fortigate_wifi_does_not_cover_wired_user_devices(history, monkeypatch):
    fortiap_rest(history, monkeypatch, enabled=("system_status", "user_devices"))
    history.fortinet["diagnose user device list"] = json.loads(DEVICES.read_text())["user_devices"]
    capture(history, "user_devices", "wifi_clients")

    report = inventory(history, limit=100, max_bytes=48_000)
    assert report["status"] == "partial"
    assert wiring(report)["wifi_clients"]["state"] == "used"
    assert wiring(report)["mac"] == {"target": "gateway", "kind": "mac",
                                       "state": "missing", "reason": "unsupported_platform"}
    assert report["returned"] == report["total"]
    wired = [client for client in report["clients"] if client["attachments"] == []]
    assert wired
    assert all(client["currently_attached"] == "unknown" for client in wired)
    assert all(client["currently_attached"] is not False for client in report["clients"])
    assert any(client["currently_attached"] is True for client in report["clients"])


@pytest.mark.parametrize("profile", ["cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos",
                                     "juniper_junos", "juniper_junos_els"])
def test_expected_sources_without_captures(history, profile):
    from history_support import eos

    device = eos("switch", 10, enabled=("version",))
    device["platform"] = device["helper"]["ssh_platform"] = profile
    history.configure(device)
    report = inventory(history)
    assert report["status"] == "partial" and report["clients"] == []
    entries = wiring(report)
    assert set(entries) == {"mac", "lldp", "lag"}
    for kind in entries:
        assert entries[kind]["state"] == "missing"
    if profile == "juniper_junos":
        assert entries["mac"]["reason"] == "unsupported_platform"


def test_fortigate_asic_bridge_is_unavailable_for_client_coverage(history):
    entry = fortigate("gateway", 10, serials=(), enabled=("system_status", "bridge_mac_table"))
    entry["helper"]["read_inventory"]["switches"] = ["internal"]
    history.configure(entry)
    body = FIXTURES / "real/fortinet/fortios_local_bridge_source/bridge_80f.out"
    history.fortinet["diagnose netlink brctl name host internal"] = body.read_text()
    unit, = capture(history, "mac")["devices"][0]["units"]
    assert (unit["status"], unit["reason"], unit["row_count"]) == ("failed", "unsupported", 0)
    assert unit["snapshot_id"]
    report = inventory(history)
    assert report["status"] == "partial" and report["clients"] == []
    assert wiring(report)["mac"] == {"target": "gateway", "kind": "mac",
                                       "state": "missing", "reason": "unsupported"}
