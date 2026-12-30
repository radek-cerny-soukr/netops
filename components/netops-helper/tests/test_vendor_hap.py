"""FortiOS Wi-Fi read deadline and optional managed AP uplink evidence."""

from hashlib import sha256
from types import SimpleNamespace
import json

import pytest

from netops_helper import engine, tables, triage_wifi
from netops_helper.proxy import Proxy
from netops_core.plugins.ft.read import costs, wifi_rest
from support.wifi_plugin import patch_get
from netops_core.read.proxy_contract import WIFI_TRIAGE_READ_SECONDS
from test_triage_wifi import AP2, CLIENT, NOW, outputs
from test_wifi_diagnostic import live_answer
from test_wifi_rest import auth


def answer(text):
    return {"ok": True, "text": text, "content_sha256": sha256(text.encode()).hexdigest()}


PHASES = ("system_status", "arp_table", "live", "pause1", "sample1", "pause2", "sample2",
          "events", "wifi_events", "wifi_ap_status", "wifi_vap_status", "wifi_rf_analysis",
          "wifi_neighbors", "neighbors")


@pytest.mark.parametrize("phase", PHASES)
def test_one_deadline_stops_all_later_reads_and_waits(phase):
    now, calls = [0.0], []
    data = outputs()
    station = live_answer()
    station["records"][0]["ip"] = "192.0.2.19"

    def step(name, value):
        calls.append(name)
        if phase == name:
            now[0] = WIFI_TRIAGE_READ_SECONDS
        return value

    def pause(seconds):
        assert seconds == 3.0
        now[0] += seconds
        step("pause%d" % (calls.count("pause1") + 1), None)

    result = triage_wifi.run(
        lambda q, p: step(q, answer(data[q])), lambda: NOW, None, "192.0.2.19", "gate",
        live=lambda: step("live", station), monotonic=lambda: now[0], pause=pause, deadline=WIFI_TRIAGE_READ_SECONDS,
        sample_live=lambda: step("sample%d" % (calls.count("sample1") + 1), station),
        event_read=lambda mac: step("events", {"ok": False}),
        neighbor_read=lambda: step("neighbors", {"ok": True, "rogue": [], "interfering": []}))
    assert calls == list(PHASES[:PHASES.index(phase) + 1])
    assert result["complete"] is False
    assert any("timeout" in (gap.get("reason"), gap.get("error_code")) for gap in result["missing"])
    if phase == "system_status":
        assert result["verdict"] == "incomplete" and result["failed_step"] == phase
    else:
        assert triage_wifi.overview(result)["complete"] is False


def test_pacing_login_and_each_get_use_the_same_budget(monkeypatch):
    now, sent = [100.0], []
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    monkeypatch.setattr(engine.time, "monotonic", lambda: now[0])

    def read(target, platform, query, parameters):
        assert query == "system_status"
        assert engine._lane_wait(now[0] + 100, 5) == 5
        now[0] += 5
        assert engine._read_timeout(100) == WIFI_TRIAGE_READ_SECONDS - 5
        now[0] += WIFI_TRIAGE_READ_SECONDS - 9
        assert engine._overview_read_timeout(10) == 4
        return answer(outputs()[query])

    def get(target, path, budget_seconds):
        sent.append((path.rsplit("/", 1)[-1], budget_seconds))
        now[0] += 2
        return {"records": [], "unparsed_rows": 0, "content_sha256": "a" * 64}

    monkeypatch.setattr(engine, "triage_wifi_read", read)
    monkeypatch.setattr(engine, "fortios_wifi_get", get)
    result = engine.triage_wifi(auth(), mac=CLIENT)
    assert sent == [("client", 4), ("managed_ap", 2)]
    assert result["complete"] is False and engine._active_read_budget() is None
    assert now[0] - 100 + 6 <= 55


def test_transport_timeout_is_a_gap():
    def read(query, params):
        if query == "wifi_events":
            raise TimeoutError
        return answer(outputs()[query])

    result = triage_wifi.run(read, lambda: NOW, CLIENT, None, "gate")
    assert result["complete"] is False
    assert any(gap["step"] == "wifi_events" and gap["reason"] == "timeout" for gap in result["missing"])


SWITCH = "S000SSSS00000002"
PORT = {"managed_switch": SWITCH, "port": "port3"}
INVENTORY = {"managed_switches": (SWITCH,), "managed_switch_ports": ("port3",)}
LLDP, STATS = "switch_lldp_port", "managed_switch_port_stats"
QUERIES = ("system_status", "wifi_events", "wifi_ap_status", "wifi_vap_status", "wifi_rf_analysis",
           "wifi_neighbors", LLDP, STATS)
WTP = f"""WTP: {AP2}  0-198.51.100.2:5246
    wtp-id           : {AP2}
    local-ip-addr    : 198.51.100.2
    board-mac        : 00:00:5e:00:53:02
    connection-state : Connected
  LLDP               : enabled (total 1)
    local port       : wan
    chassis id       : mac 00:00:5e:00:53:03
    sys name         : {SWITCH}
    port id          : port3
    ip               : 203.0.113.3
"""
NEIGHBOR = f"""Vdom: root
Managed Switch : {SWITCH} 0
Neighbor learned on port port3 by LLDP protocol
Chassis ID: 00:00:5e:00:53:02 (mac)
System Name: host01
Management IP Address: 198.51.100.2
Management IP Address: 2001:db8:1::2
Port ID: 00:00:5e:00:53:02 (mac)
Port description: eth0
"""
COUNTERS = f"""Vdom: root
{SWITCH}:
Port(port3, hwport 3) is HW Admin up, SW Admin up, line protocol is up
Interface Type is Serial Gigabit Media Independent Interface(SGMII/SerDes)
Address is 00:00:5E:00:53:05, None loopback
MTU 9216 bytes, Encapsulation IEEE 802.3/Ethernet-II
full-duplex, 1000 Mb/s, link type is auto
input  : 2293186 bytes, 8408 packets, 0 errors, 56 drops, 0 oversizes
         7900 unicasts, 382 multicasts, 126 broadcasts, 0 unknowns
output : 10014141 bytes, 10832 packets, 0 errors, 6 drops, 0 oversizes
         9512 unicasts, 1109 multicasts, 211 broadcasts
0 fragments, 0 undersizes, 0 collisions, 0 jabbers
"""


@pytest.fixture
def replay(monkeypatch):
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    monkeypatch.setattr(engine, "datetime", SimpleNamespace(now=lambda zone: NOW))
    original = triage_wifi.run
    monkeypatch.setattr(triage_wifi, "run", lambda read, clock, *args, **kw:
                        original(read, lambda: NOW, *args, pause=lambda seconds: None, **kw))

    def run(*, queries=QUERIES, inventory=INVENTORY, wtp=WTP, neighbor=NEIGHBOR, counters=COUNTERS,
            refused=None, failure=None, expire=None, spare=0.0, summary=False, rest=None):
        calls, now = [], [0.0]
        monkeypatch.setattr(engine.time, "monotonic", lambda: now[0])
        data = outputs(wifi_ap_status=wtp, **{LLDP: neighbor, STATS: counters})

        def read(target, platform, query, parameters):
            calls.append((query, parameters))
            if query == expire:
                now[0] = WIFI_TRIAGE_READ_SECONDS - spare
            if query == refused:
                raise engine.PolicyScopeError("denied")
            if query == failure:
                return {"ok": False, "reason": "transport_error", "error_code": "ssh_unavailable"}
            return answer(data[query])

        monkeypatch.setattr(engine, "triage_wifi_read", read)
        changes = {} if rest else {"fortios_rest_token": None}
        if rest:
            patch_get(monkeypatch, rest)
        result = engine.triage_wifi(auth(enabled_queries=queries, read_inventory=inventory, **changes),
                                    mac=CLIENT, summary=summary)
        return result, calls
    return run


def test_only_last_two_reads_and_same_cumulative_counts_as_standalone_tables(replay):
    base, calls = replay(queries=QUERIES[:-2])
    result, extended = replay()
    assert extended == calls + [(LLDP, PORT), (STATS, PORT)]
    assert result["checked"][-2:] == [LLDP, STATS]
    assert "switch port" not in result["vantage"]["does_not_see"]
    for key in ("verdict", "rf_verdict", "findings", "hypotheses", "firmware_support"):
        assert result[key] == base[key]
    for drops in (56, 61):
        text = COUNTERS.replace("56 drops", f"{drops} drops")
        full, _ = replay(counters=text)
        summary, _ = replay(counters=text, summary=True)
        port = full["chain"]["switch_port"]
        assert summary["chain"]["switch_port"] == {k: v for k, v in port.items() if k != "sources"}
        assert [s["query"] for s in port["sources"]] == [LLDP, STATS]
        assert port["status"] == "confirmed" and PORT.items() <= port.items()
        interface, = tables.parse("fortinet", "interface", STATS, text)["records"]
        counts, = tables.parse("fortinet", "interface_errors", STATS, text)["records"]
        assert port["oper_status"] == interface["oper_status"] == "up"
        assert port["speed"] == interface["speed"] == "1000M" and port["duplex"] == "full"
        assert port["link_speed_bps"] == counts["link_speed_bps"] == 10**9
        assert port["cumulative"].items() <= counts.items()
        assert [port["cumulative"][k] for k in ("rx_errors", "tx_errors", "discards_in", "discards_out")] == [0, 0, drops, 6]


@pytest.mark.parametrize("queries,inventory", [
    (QUERIES[:-1], INVENTORY), (QUERIES[:-2] + (STATS,), INVENTORY),
    (QUERIES, {"managed_switches": (SWITCH,)}), (QUERIES, {"managed_switch_ports": ("port3",)}),
])
def test_no_opt_in_is_identical_including_order_and_price(replay, queries, inventory):
    base, calls = replay(queries=QUERIES[:-2])
    result, actual = replay(queries=queries, inventory=inventory)
    assert calls == actual and json.dumps(result) == json.dumps(base)
    section = SimpleNamespace(catalog_platform=lambda: "fortinet", enabled_queries=queries, read_inventory=inventory)
    assert costs.rest_surcharge("wifi_triage", None, section) == 0
    assert costs.rest_surcharge("wifi_triage", "synthetic", section) == 8


def test_reserve_two_independently_of_rest_and_only_on_fortios():
    section = SimpleNamespace(catalog_platform=lambda: "fortinet", enabled_queries=QUERIES, read_inventory=INVENTORY)
    assert Proxy._rate_cost("wifi_triage", None, section) == 9
    assert Proxy._rate_cost("wifi_triage", "synthetic", section) == 17
    assert costs.rest_surcharge("wifi_clients", "synthetic", section) == 0
    section.catalog_platform = lambda: "ios"
    assert costs.rest_surcharge("wifi_triage", None, section) == 0


@pytest.mark.parametrize("query", [LLDP, STATS])
@pytest.mark.parametrize("problem", ["refused", "failure", "expire"])
def test_failed_port_reads_cannot_confirm_or_change_wifi_verdict(replay, query, problem):
    result, calls = replay(**{problem: query})
    assert calls[-1] == (query, PORT)
    assert result["chain"]["switch_port"]["status"] == "unknown"
    assert result["complete"] is False
    assert "switch port" in result["vantage"]["does_not_see"]
    assert result["verdict"] == replay(queries=QUERIES[:-2])[0]["verdict"]
    if problem == "expire":
        assert result["chain"]["switch_port"]["reason"] == "timeout"


@pytest.mark.parametrize("wtp", [
    WTP * 2, WTP + WTP.replace(AP2, "FAPEXAMPLE0000001"),
    WTP.replace("53:03", "53:02"), WTP.replace("total 1", "total 2"), WTP.replace("total 1", "total 0"),
    WTP.replace(" (total 1)", ""), WTP.replace("enabled", "disabled"),
    WTP + "    port id : port3\n", WTP + f"    sys name : {SWITCH}\n",
    WTP + "  LLDP : enabled (total 1)\n", WTP.replace("    board-mac", "    board-mac : 00:00:5e:00:53:03\n    board-mac"),
    WTP.replace("00:00:5e:00:53:02", ""), WTP.replace("0-198.51.100.2", "0-198.51.100.4"),
    WTP.replace(SWITCH, SWITCH.lower()), WTP.replace(SWITCH, SWITCH[:-1] + "1"),
    WTP.replace("port3", "port30"), WTP.replace("port3", "port3;"), WTP.replace("Connected", "Disconnected"),
])
def test_untrusted_or_ambiguous_ap_never_selects_a_port(replay, wtp):
    result, calls = replay(wtp=wtp)
    assert result["chain"]["switch_port"]["status"] == "unknown"
    assert not set(q for q, _ in calls).intersection((LLDP, STATS))


@pytest.mark.parametrize("neighbor", [
    "", NEIGHBOR.split("Neighbor")[0], NEIGHBOR + NEIGHBOR[NEIGHBOR.index("Neighbor"):],
    NEIGHBOR.replace("port3", "port23"), NEIGHBOR.replace(SWITCH, SWITCH[:-1] + "1"),
    NEIGHBOR.replace("53:02", "53:03"), NEIGHBOR.replace("198.51.100.2", "192.0.2.3"),
    NEIGHBOR.replace("198.51.100.2", "bad"), NEIGHBOR + "Management IP Address: 198.51.100.2\n",
    NEIGHBOR + "Chassis ID: 00:00:5e:00:53:02 (mac)\n",
])
def test_wrong_or_ambiguous_neighbor_stops_before_statistics(replay, neighbor):
    result, calls = replay(neighbor=neighbor)
    assert calls[-1] == (LLDP, PORT)
    assert result["chain"]["switch_port"]["status"] == "unknown"


@pytest.mark.parametrize("text", [COUNTERS * 2, COUNTERS.replace("port3", "port2"), COUNTERS.split("output")[0],
                                 COUNTERS.replace(SWITCH, SWITCH[:-1] + "1"), COUNTERS.replace("56 drops", "bad drops")])
def test_incomplete_or_foreign_port_statistics_are_unknown(replay, text):
    result, _ = replay(counters=text)
    assert result["chain"]["switch_port"] == {"status": "unknown", "reason": "unparsed"}


def station_get(paths, neighbors, copies=1, **fields):
    def get(target, path, **options):
        paths.append(path)
        rows = []
        if path == wifi_rest.MONITOR + "client":
            rows = [{"mac": CLIENT, "ip": "192.0.2.2", "wtp_id": AP2, "ssid": "ssid01", "wtp_ip": "198.51.100.2"}]
        elif path == wifi_rest.MONITOR + "managed_ap":
            rows = [{"serial": AP2, "wtp_id": AP2, "connection_state": "Connected", "local_addr": "198.51.100.2",
                     "board_mac": "00:00:5e:00:53:02", "lldp": neighbors, **fields}] * copies
        return {"status": "success", "http_method": "GET", "vdom": "root", "results": rows}
    return get


UPLINK = {"local_port": "wan", "chassis_id": "mac 00:00:5e:00:53:03", "system_name": SWITCH,
          "port_id": "port3", "ip": "203.0.113.3"}


@pytest.mark.parametrize("wtp", [WTP, WTP.split("  LLDP")[0]])
def test_rest_and_ssh_agree_or_rest_supplies_lldp_with_ssh_board_identity(replay, wtp):
    paths = []
    result, calls = replay(wtp=wtp, rest=station_get(paths, [UPLINK]))
    assert calls[-2:] == [(LLDP, PORT), (STATS, PORT)]
    assert result["chain"]["switch_port"]["status"] == "confirmed"
    assert result["chain"]["live_client"]["ap_serial"] == AP2
    assert "switch port" in result["vantage"]["sees"]
    assert result["vantage"]["does_not_see"] == "the cause of port errors or drops"
    assert paths == [wifi_rest.MONITOR + "client", wifi_rest.MONITOR + "managed_ap", wifi_rest.DEVICES,
                     wifi_rest.MONITOR + "client", wifi_rest.MONITOR + "client", wifi_rest.wireless_log_path(CLIENT)]


@pytest.mark.parametrize("neighbors,fields,wtp", [
    ([UPLINK], {}, ""), ([UPLINK], {}, WTP.replace("00:00:5e:00:53:02", "")),
    ([UPLINK], {}, WTP.replace("total 1", "total 2")), ([UPLINK], {"copies": 2}, WTP),
    ([UPLINK], {"local_addr": "198.51.100.3"}, WTP), ([UPLINK] * 2, {}, WTP),
    ([{**UPLINK, "port_id": "port1"}], {}, WTP), ([{**UPLINK, "chassis_id": "mac 00:00:5e:00:53:02"}], {}, WTP),
    ([{**UPLINK, "system_name": SWITCH.lower()}], {}, WTP), ([], {}, WTP), (UPLINK, {}, WTP), ([None], {}, WTP),
])
def test_rest_conflicts_and_missing_ssh_identity_do_not_fall_back_to_a_guess(replay, neighbors, fields, wtp):
    result, calls = replay(wtp=wtp, rest=station_get([], neighbors, **fields))
    assert not set(q for q, _ in calls).intersection((LLDP, STATS))
    assert "switch port" in result["vantage"]["does_not_see"]
    assert result["chain"]["switch_port"]["status"] == "unknown"


@pytest.mark.parametrize("port", ["port1", "port23"])
def test_empty_port_and_other_switch_are_not_ap_neighbors(replay, port):
    other = f"""Managed Switch : {SWITCH} 0
Neighbor learned on port port23 by LLDP protocol
Chassis ID: 00:00:5e:00:53:06 (mac)
System Name: host02
Management IP Address: 203.0.113.2
Port ID: port1 (ifname)
"""
    result, calls = replay(wtp=WTP.replace("port3", port), inventory={**INVENTORY, "managed_switch_ports": (port,)},
                           neighbor=other if port == "port23" else "Vdom: root\n")
    assert calls[-1] == (LLDP, {**PORT, "port": port})
    assert result["chain"]["switch_port"]["status"] == "unknown"


def test_catalogue_enforces_both_slots_and_audits_each_read(monkeypatch):
    commands, audit = [], []
    data = outputs(wifi_ap_status=WTP)
    monkeypatch.setattr(engine, "record", lambda event, **fields: audit.append((event, fields["status"])))
    monkeypatch.setattr(engine, "_sequence_read", lambda *args: (None, data["wifi_events"]))
    prefix = "diagnose switch-controller switch-info "
    lldp = prefix + f"lldp neighbors-detail {SWITCH} port3"
    stats = prefix + f"port-stats {SWITCH} port3"

    def read(target, platform, command):
        commands.append(command)
        if command == lldp or command == stats:
            return 0, NEIGHBOR if command == lldp else COUNTERS
        query = {"get system status": "system_status", "get wireless-controller wtp-status": "wifi_ap_status",
                 "get wireless-controller vap-status": "wifi_vap_status",
                 f"get wireless-controller rf-analysis {AP2}": "wifi_rf_analysis"}[command]
        return 0, data[query]

    monkeypatch.setattr(engine, "read_from_device", read)
    target = auth(enabled_queries=QUERIES, read_inventory=INVENTORY, fortios_rest_token=None)
    result = engine.triage_wifi(target, mac=CLIENT)
    assert commands[-2:] == [lldp, stats]
    assert result["chain"]["switch_port"]["status"] == "confirmed"
    assert audit[-5:] == [("triage_wifi_read", "started"), ("triage_wifi_read", "ok")] * 2 + [("triage_wifi", "ok")]
    for invalid in ({"port": "port4"}, {"managed_switch": SWITCH[:-1] + "1"}):
        with pytest.raises(ValueError, match="is not enrolled in target inventory"):
            engine.triage_wifi_read(target, "fortinet", LLDP, {**PORT, **invalid})
    assert commands[-2:] == [lldp, stats]


@pytest.mark.parametrize("phase", ["preflight", "cleanup"])
def test_deadline_includes_preflight_and_cleanup(monkeypatch, phase):
    now, calls = [0.0], []
    monkeypatch.setattr(engine.time, "monotonic", lambda: now[0])

    def record(event, **fields):
        if event == "triage_wifi" and fields["status"] == "started" and phase == "preflight":
            now[0] = WIFI_TRIAGE_READ_SECONDS

    def read(target, platform, query, parameters):
        calls.append(query)
        if query == "system_status" and phase == "cleanup":
            engine._FORTINET_READER.get().stack.callback(cleanup)
        return answer(outputs(wifi_ap_status=WTP, **{LLDP: NEIGHBOR, STATS: COUNTERS})[query])

    def cleanup():
        now[0] = 55.0

    monkeypatch.setattr(engine, "record", record)
    monkeypatch.setattr(engine, "triage_wifi_read", read)
    result = engine.triage_wifi(auth(enabled_queries=QUERIES, read_inventory=INVENTORY, fortios_rest_token=None), mac=CLIENT)
    assert result["complete"] is False
    assert result["missing"][-1]["reason"] == "timeout"
    if phase == "preflight":
        assert not calls and result["chain"]["switch_port"]["reason"] == "timeout"


@pytest.mark.parametrize("phase,spare", [("wifi_rf_analysis", 1.5), (LLDP, 0.5)])
def test_stop_before_an_optional_read_that_cannot_fit(replay, phase, spare):
    result, calls = replay(expire=phase, spare=spare)
    assert calls[-1][0] == phase
    assert result["chain"]["switch_port"] == {"status": "unknown", "reason": "timeout"}
    assert result["complete"] is False


def test_standalone_runner_uses_the_same_bound_port_parsers():
    data = outputs(wifi_ap_status=WTP, **{LLDP: NEIGHBOR, STATS: COUNTERS})
    result = triage_wifi.run(lambda q, p: answer(data[q]), lambda: NOW, CLIENT, None, "gate",
                             read_inventory=INVENTORY, enabled_queries=QUERIES)
    assert result["chain"]["switch_port"]["status"] == "confirmed"
