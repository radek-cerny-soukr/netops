"""triage_port of Fabric Engine through the proxy and engine on the recorded replies of three switches (see TRIAGE).

Real as recorded: port 1/1 of node_a (member of an MLT, no PoE). The optics replies of the 4220 and the 5320 were
recorded on an empty port, node_a has no `poe_power_measurement`; the other replies of a port on the 4220 are those of
1/11. Everything `derived` or changed below is a recorded reply with the named port or value replaced.
The boot flags are refused as to every read-only account, see `test_fabric_engine_triage_health`."""

import pytest

from netops_core import session
from netops_core.plugins.xt.identity import fabric_engine_ssh
from netops_helper import derived_visibility, disclosure, engine, plugin_host
from netops_helper.auth import PolicyScopeError
from test_fabric_engine_public import CATALOG, DERIVED, TRIAGE, VM, public  # noqa: F401
from test_fabric_engine_triage_health import HW_4220, HW_5320, NODE_A, UNVERIFIED, VERIFIED, Sessions, reasons

QUERIES = ("port_state", "port_name", "port_l1", "port_vlan", "port_errors", "optics_basic", "optics_temperature",
           "optics_voltage", "optics_detail", "lldp_neighbors_port", "lag", "lacp_actor_port", "mac_table", "poe_port",
           "poe_power_measurement")
RECORDED = {NODE_A: "1/1", HW_5320: "1/1", HW_4220: "1/11"}
REFUSED = "% Invalid input detected at '^' marker.\n"


def command(query, port):
    entry = CATALOG.QUERIES[query]
    return entry.command.format(interface=port) if "interface" in entry.slots else (
        entry.command.partition(" {")[0])


def replies(node, port, **changed):
    found = {query: TRIAGE[node][query]["text"] for query in (*QUERIES, "version", "software") if query in TRIAGE[node]}
    found.setdefault("poe_power_measurement", found["poe_port"])
    found["boot_flags"] = VM["boot_flags_readonly"]["text"]
    for query in QUERIES:
        if port != RECORDED[node] and "interface" in CATALOG.QUERIES[query].slots:  # derived
            found[query] = found[query].replace(RECORDED[node].ljust(8), port.ljust(8))
    for query, change in changed.items():
        if isinstance(change, tuple):
            assert change[0] in found[query], (query, change)
            change = found[query].replace(*change, 1)
        found[query] = change
    return found


@pytest.fixture
def triage(public, monkeypatch):
    def run(node, port=None, *, queries=("version", *QUERIES), call=engine.triage_port, **changed):
        port = port or RECORDED[node]
        auth = public("triage_port", queries=list(queries), interfaces=(port,), interface=port)
        wire = Sessions(output={command(query, port): text for query, text in replies(node, port, **changed).items()})
        monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
        return call(auth, port), wire

    return run


def commands(port):
    return [*VERIFIED, *(command(query, port) for query in QUERIES)]


def test_a_recorded_member_port_is_read_in_one_session(triage):
    result, wire = triage(NODE_A)
    assert wire.opened == 1 and wire.commands == commands("1/1")
    assert result["missing"] == [] and result["findings"] == []
    assert result["ok"] and result["verdict"] == "no_fault_observed"
    assert result["warnings"] == ["security_mode_unverified"]
    evidence = result["evidence"]
    assert evidence["interface"]["records"] == [{"name": "1/1", "admin_status": "up", "oper_status": "up"}]
    assert evidence["port_vlan"]["records"][0]["vlan_ids"] == [4051, 4052]
    assert [row["mlt_id"] for row in evidence["lag"]["records"]] == [512]
    assert {row["destination"] for row in evidence["mac_entry"]["records"]} == {"MLT-512"}
    assert evidence["mac_entry"]["total"] == 4
    assert evidence["lacp_member"]["records"][0]["aggregating"] is False
    assert len(evidence["lldp_neighbor"]["records"]) == 1
    assert {evidence[name]["status"] for name in ("poe_port", "poe_power")} == {"not_applicable"}
    assert {evidence[name]["status"] for name in ("optics_port", "optics_detail", "optics_temperature")} == {"empty"}


MAC_NEIGHBOR = "PortId   : MAC Address        00:00:5e:00:53:04"


def test_a_neighbor_port_named_by_its_mac_address(triage):
    [row] = triage(HW_4220)[0]["evidence"]["lldp_neighbor"]["records"]
    assert (row["neighbor_port"], row["neighbor_port_subtype"]) == ("00:00:5e:00:53:04", "MAC Address")
    assert row["chassis_id"] == "00:00:5e:00:53:03"


def test_a_neighbor_port_name_with_a_space_stays_whole(triage):
    [row] = triage(HW_5320)[0]["evidence"]["lldp_neighbor"]["records"]
    assert (row["neighbor_port"], row["neighbor_port_subtype"]) == ("gigabitEthernet 1/0/12", "IfName")
    assert row["chassis_id"] == "00:00:5e:00:53:05"


@pytest.mark.parametrize(("subtype", "value"), [
    ("Network Address", "192.0.2.7"), ("Interface Name", "ge-0/0/1"), ("Interface Alias", "uplink to core"),
    ("Local Assigned", "Slot 1 Port 2"), ("Port Component", "backplane 3"), ("Agent Circuit Id", "circuit 12"),
])
def test_a_neighbor_identifier_of_a_two_word_type(triage, subtype, value):  # derived from the recorded reply
    printed = f"{subtype:<19}{value}"
    result, _ = triage(HW_4220, lldp_neighbors_port=(MAC_NEIGHBOR, "PortId   : " + printed))
    [row] = result["evidence"]["lldp_neighbor"]["records"]
    assert (row["neighbor_port"], row["neighbor_port_subtype"]) == (value, subtype)
    result, _ = triage(HW_4220, lldp_neighbors_port=("MAC Address        00:00:5e:00:53:03", printed))
    assert result["evidence"]["lldp_neighbor"]["records"][0]["chassis_id"] == value


def test_a_neighbor_port_type_without_a_value_is_not_a_port(triage):  # derived
    result, _ = triage(HW_4220, lldp_neighbors_port=(MAC_NEIGHBOR, "PortId   : MAC Address"))
    assert result["evidence"]["lldp_neighbor"]["status"] not in ("ok", "empty")
    assert result["verdict"] == "incomplete"


def test_a_port_that_powers_a_device(triage):
    result, _ = triage(HW_4220)
    evidence = result["evidence"]
    assert result["missing"] == [] and result["findings"] == [] and result["verdict"] == "no_fault_observed"
    assert result["identity"]["model"] == "4220-12P-4X" and result["firmware_support"]
    [name], [l1] = evidence["port_name"]["records"], evidence["port_l1"]["records"]
    assert name == {"port": "1/11", "name": None, "description": "1000BaseTX", "oper_status": "up", "duplex": "full",
                    "speed_mbps": 1000, "vlan_mode": "Access"}
    assert (l1["auto_negotiation"], l1["origin"], l1["admin_speed_mbps"], l1["oper_duplex"], l1["oper_speed_mbps"]) == (
        True, "CONFIG", 100, "full", 1000)
    assert l1["advertisements"] == ["10F", "10H", "100F", "100H", "1000F"]
    assert evidence["poe_port"]["records"][0]["status"] == "DeliveringPower"
    assert evidence["poe_power"]["records"] == [{"port": "1/11", "voltage_v": 54.5, "current_ma": 57, "power_w": 3.1}]
    assert [row["mac"] for row in evidence["mac_entry"]["records"]] == ["00:00:5e:00:53:03"]
    assert evidence["lag"]["status"] == "empty"
    # One link failure and 19 discards since the last clear are facts.
    [errors] = evidence["interface_errors"]["records"]
    assert (errors["link_failures"], errors["discards"]) == (1, 19)


def test_the_response_has_the_shape_of_the_other_systems(triage):
    result, _ = triage(HW_4220)
    assert set(result) == {"target", "platform", "ok", "interface", "identity", "firmware_support", "evidence",
                           "findings", "missing", "unavailable", "verdict", "vantage", "warnings"}
    assert result["unavailable"] == ["spanning_tree_state", "optical_power"]
    assert "spanning tree" in result["vantage"]["does_not_see"] and result["vantage"]["packets_sent"] is False


def test_a_switch_without_poe(triage):
    result, _ = triage(HW_5320)
    assert result["missing"] == [] and result["verdict"] == "no_fault_observed"
    assert result["evidence"]["poe_port"] == {"query": "poe_port", "status": "not_applicable", "records": []}


# The words of a port without link are those of `show interfaces gigabitethernet` (ports-virtual-9.3.1.json).
DOWN = {"port_name": ("up       full     1000 ", "down     half     0    "),
        "port_l1": ("full 1000   disable", "     0      disable")}


def test_a_port_without_poe_on_a_poe_switch_and_without_link(triage):
    result, _ = triage(HW_4220, "1/13", **DOWN)
    assert result["missing"] == []
    assert result["findings"] == [{"code": "link_down", "source": "interface", "port": "1/13"}]
    assert result["verdict"] == "findings"
    assert result["evidence"]["poe_port"]["status"] == result["evidence"]["poe_power"]["status"] == "not_applicable"
    [l1] = result["evidence"]["port_l1"]["records"]
    assert l1["oper_duplex"] is None and l1["oper_speed_mbps"] == 0


def test_a_disabled_port_is_no_fault(triage):
    result, _ = triage(HW_4220, "1/13", port_state=("1/13       up  ", "1/13       down"), **DOWN)
    assert result["evidence"]["interface"]["records"] == [
        {"name": "1/13", "admin_status": "down", "oper_status": "down"}]
    assert result["missing"] == [] and result["findings"] == [] and result["verdict"] == "no_fault_observed"


def test_a_port_that_the_switch_does_not_list_is_not_healthy(triage):
    refused = {query: REFUSED for query in QUERIES if "interface" in CATALOG.QUERIES[query].slots}
    result, wire = triage(HW_5320, "1/49", **refused)
    assert wire.opened == 1
    [missing] = result["missing"]
    assert (missing["step"], missing["reason"]) == ("port_state", "port_not_found") and "1/49" in missing["detail"]
    assert result["ok"] is False and result["verdict"] == "incomplete" and result["findings"] == []
    assert result["warnings"] == ["security_mode_unverified"]
    assert set(result["evidence"]) == {"interface"} and result["evidence"]["interface"]["records"] == []


def test_a_port_missing_from_a_cut_list_is_not_reported_as_absent(triage):
    text = replies(HW_4220, "1/11")["port_state"]
    cut = fabric_engine_ssh.Result(2, text[:text.index("1/11 ")].encode(), "", "t0", "t1", complete=False)
    result, _ = triage(HW_4220, port_state=cut)
    assert reasons(result) == {"port_state": "unparsed"} and result["verdict"] == "incomplete"


@pytest.mark.parametrize("port", ["1/2", "1/1 ", "1/1;reset", "mgmt", "1/1-1/2", "", "1"])
@pytest.mark.parametrize("queries", [("version", *QUERIES), ("version", "port_state")])
def test_a_foreign_port_is_refused_before_any_session(public, monkeypatch, port, queries):
    auth = public("triage_health", queries=list(queries))
    monkeypatch.setattr(fabric_engine_ssh, "open_session", lambda *_a, **_kw: pytest.fail("unexpected SSH"))
    with pytest.raises((ValueError, PolicyScopeError)):
        engine.triage_port(auth, port)


@pytest.mark.parametrize("queries, arguments, data", [
    (QUERIES, {"interface": "1/2"}, {"field": "interfaces"}),
    (QUERIES, {"interface": "1/1;reset"}, {"field": "interface"}),
    (QUERIES, {"interface": "1/1", "domain": "s1"}, {"field": "domain"}),
    (("port_errors",), {"interface": "1/1"}, {"field": "enabled_queries"}),
])
def test_the_proxy_refuses_what_the_target_does_not_allow(public, queries, arguments, data):
    [answer] = public("triage_port", queries=["version", *queries], **arguments)
    assert data.items() <= answer["error"]["data"].items()


def test_the_domain_belongs_to_switch_engine(public, monkeypatch):
    auth = public("triage_health", queries=["version", *QUERIES])
    monkeypatch.setattr(fabric_engine_ssh, "open_session", lambda *_a, **_kw: pytest.fail("unexpected SSH"))
    with pytest.raises(ValueError, match="domain applies only to Switch Engine triage_port"):
        engine.triage_port(auth, "1/1", "s1")


OPTICS = "1/11     -5.0 0.0 {} 70.0 75.0 {}\n"
FINDINGS = [
    ("port_errors", ("1/11     0       0 ", "1/11     0       7 "),
     {"code": "cumulative_errors_present", "source": "interface_errors", "counters": {"crc": 7}}),
    ("poe_port", ("DeliveringPower", "Fault          "), {"code": "poe_fault", "source": "poe_port", "fault": "Fault"}),
    ("lacp_actor_port", ("false act long indi", "true  act long aggr"),
     {"code": "lacp_not_collecting_distributing", "source": "lacp_member"}),
]


@pytest.mark.parametrize("query, change, finding", FINDINGS)
def test_a_fault_reported_by_the_switch_is_a_finding(triage, query, change, finding):
    result, _ = triage(HW_4220, **{query: change})
    [found] = result["findings"]
    meaning = found.pop("meaning", "do not prove an ongoing fault")
    assert found == finding and "do not prove an ongoing fault" in meaning
    assert result["missing"] == [] and result["verdict"] == "findings"


def test_an_attached_lacp_port_is_no_finding(triage):
    result, _ = triage(HW_4220, lacp_actor_port=("0        0        false act long indi", "512      512      true  act long aggr"))
    assert result["findings"] == [] and result["missing"] == []


@pytest.mark.parametrize("value, alarm", [("40.0", False), ("75.0", True), ("-6.0", True)])
def test_the_module_temperature_is_judged_by_the_thresholds_of_the_switch(triage, value, alarm):
    # Derived: no recorded port has a module; the row follows the recorded column titles.
    text = replies(HW_4220, "1/11")["optics_temperature"].rstrip("\n") + "\n" + OPTICS.format(value, "Normal")
    result, _ = triage(HW_4220, optics_temperature=text)
    assert result["missing"] == []
    assert [item["code"] for item in result["findings"]] == ["optical_alarm"] * alarm
    if alarm:
        assert result["findings"][0]["alerts"] == [
            {"temperature_c": float(value), "low_alarm": -5.0, "high_alarm": 75.0}]


def test_the_documented_module_and_an_unread_detail_are_kept(triage):
    text = replies(HW_4220, "1/11")["optics_detail"] + "Rx power : -40.0 dBm\n"
    result, _ = triage(NODE_A, optics_basic=DERIVED["optics"]["text"], optics_detail=text)
    assert result["evidence"]["optics_port"]["records"][0]["module_type"] == "10GBASE-SR"
    assert "-40.0 dBm" in result["evidence"]["optics_detail"]["untrusted_device_output"]
    assert result["missing"] == [] and result["findings"] == []


@pytest.mark.parametrize("query", QUERIES)
def test_a_reply_cut_by_the_transport_does_not_look_healthy(triage, query):
    text = replies(HW_4220, "1/11")[query]
    result, wire = triage(HW_4220, **{query: fabric_engine_ssh.Result(2, text.encode(), "", "t0", "t1", complete=False)})
    assert reasons(result) == {query: "unparsed", **({"mac_table": "lag_unverified"} if query == "lag" else {})}
    assert not result["ok"] and result["verdict"] == "incomplete" and wire.commands == commands("1/11")


@pytest.mark.parametrize("query", ["port_name", "port_l1", "port_vlan", "port_errors", "lacp_actor_port"])
def test_a_reply_for_another_port_is_not_taken(triage, query):
    result, _ = triage(HW_4220, **{query: replies(HW_4220, "1/12")[query]})
    assert reasons(result) == {query: "unparsed"} and result["verdict"] == "incomplete"


@pytest.mark.parametrize("query", ["port_name", "port_l1"])
def test_a_damaged_row_is_named(triage, query):
    result, _ = triage(HW_4220, **{query: ("full", "fu?l")})
    assert reasons(result) == {query: "unparsed"}
    [name] = [name for name, item in result["evidence"].items() if item["query"] == query]
    [line] = result["evidence"][name]["unparsed"]
    assert line["text"].startswith("1/11") and "fu?l" in line["text"]


def test_an_unfinished_reply_does_not_confirm_a_switch_without_poe(triage):
    text = TRIAGE[HW_5320]["poe_port"]["text"]
    result, _ = triage(HW_5320, poe_port=fabric_engine_ssh.Result(2, text.encode(), "", "t0", "t1", complete=False))
    assert result["evidence"]["poe_port"]["status"] == "incomplete" and reasons(result) == {"poe_port": "unparsed"}


@pytest.mark.parametrize("query", QUERIES)
def test_a_refused_command_does_not_stop_the_others(triage, query):
    result, wire = triage(HW_4220, **{query: REFUSED})
    expected = {query: "unsupported", **({"mac_table": "lag_unverified"} if query == "lag" else {})}
    assert reasons(result) == expected and result["verdict"] == "incomplete"
    assert wire.opened == 1 and wire.commands == commands("1/11")


def test_a_lost_session_leaves_the_rest_unread(triage):
    lost = session.SessionError("withheld transport text", code="disconnected")
    result, wire = triage(HW_4220, port_errors=lost)
    assert wire.opened == 1 and wire.commands[-1] == command("port_errors", "1/11")
    assert [item["step"] for item in result["missing"]] == list(QUERIES[QUERIES.index("port_errors"):])
    assert set(reasons(result).values()) == {"transport_error"}
    assert result["verdict"] == "incomplete" and result["failed_step"] == "port_errors"
    assert result["evidence"]["port_vlan"]["records"] and "withheld" not in repr(result)


def test_a_failed_connection_is_a_failed_identity_read(public, monkeypatch):
    auth = public("triage_health", queries=["version", *QUERIES])

    def refused(*args, **options):
        raise session.SessionError("withheld transport text", code="timeout")

    monkeypatch.setattr(fabric_engine_ssh, "open_session", refused)
    result = engine.triage_port(auth, "1/1")
    assert result["ok"] is False and result["failed_step"] == "version" and reasons(result) == {"version": "timeout"}


@pytest.mark.parametrize("reply", UNVERIFIED)
@pytest.mark.parametrize("node", [NODE_A, HW_5320, HW_4220])
def test_an_unverified_security_mode_is_named_and_does_not_change_the_verdict(triage, node, reply):
    result, wire = triage(node, boot_flags=UNVERIFIED[reply])
    verified, _ = triage(node, boot_flags=VM["boot_flags"]["text"])  # recorded with an administrator account
    assert result["warnings"] == ["security_mode_unverified"] and "warnings" not in verified
    assert result["vantage"]["does_not_see"].endswith(verified["vantage"]["does_not_see"])
    assert "security mode" in result["vantage"]["does_not_see"]
    assert "security mode" not in verified["vantage"]["does_not_see"]
    same = set(verified) - {"vantage"}
    assert {name: result[name] for name in same} == {name: verified[name] for name in same}
    assert result["ok"] and result["missing"] == [] and result["verdict"] == "no_fault_observed"
    assert len(result["evidence"]) == len(QUERIES) and wire.commands == commands(RECORDED[node])


@pytest.mark.parametrize("flags, account, reason", [
    ("flags enhancedsecure-mode jitc\n", None, "unsupported"),
    (VM["boot_flags_readonly"]["text"], VM["account_admin"]["text"].replace("administrator", "observer"),
     "permission_denied"),
])
def test_a_refused_mode_or_role_reads_nothing_more(public, monkeypatch, flags, account, reason):
    auth = public("triage_port", queries=["version", *QUERIES], interfaces=("1/11",), interface="1/11")
    wire = Sessions(output={command(query, "1/11"): text for query, text in replies(
        HW_4220, "1/11", boot_flags=flags).items()})
    if account:
        wire.output["show cli username observer"] = account
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    result = engine.triage_port(auth, "1/11")
    assert reasons(result) == dict.fromkeys(("account", *QUERIES), reason) and result["verdict"] == "incomplete"
    assert wire.commands == VERIFIED and "warnings" not in result


# Derived: no recorded port has another operating state than up or down.
def link(name="up", state="up", admin="up"):
    """The changed replies of port 1/13: the operating state in `port_name` and in `port_state`."""
    text = replies(HW_4220, "1/13")["port_state"]
    [line] = [line for line in text.splitlines() if line.startswith("1/13 ")]
    changed = line.replace("down", "@", 1) if line.split()[1] == "down" else line.replace("up  ", "@", 1)
    changed = changed.replace("down", "$", 1) if line.split()[2] == "down" else changed.replace("up", "$", 1)
    changed = changed.replace("@", admin.ljust(4)).replace("$", state)
    return {"port_state": text.replace(line, changed),
            "port_name": ("up       full     1000 ", f"{name:<8} full     1000 ")}


@pytest.mark.parametrize("word", ["unknown", "testing"])
@pytest.mark.parametrize("evidence, query", [("interface", "port_state"), ("port_name", "port_name")])
def test_an_unknown_operating_state_does_not_look_healthy(triage, evidence, query, word):
    result, _ = triage(HW_4220, "1/13", **link(**{"state" if query == "port_state" else "name": word}))
    assert result["missing"] == [{"step": query, "reason": "unknown_state"}]
    assert not result["ok"] and result["verdict"] == "incomplete" and result["findings"] == []
    assert result["evidence"][evidence]["status"] == "incomplete"
    assert result["evidence"][evidence]["records"][0]["oper_status"] == word


@pytest.mark.parametrize("state, name, source", [("down", "up", "interface"), ("up", "down", "port_name")])
def test_a_link_that_changed_between_the_queries_keeps_both_observations(triage, state, name, source):
    result, _ = triage(HW_4220, "1/13", **link(state=state, name=name))
    assert [(item["step"], item["reason"]) for item in result["missing"]] == [("port_name", "state_changed")]
    assert result["findings"] == [{"code": "link_down", "source": source, "port": "1/13"}]
    assert not result["ok"] and result["verdict"] == "incomplete"
    assert [result["evidence"][item]["records"][0]["oper_status"] for item in ("interface", "port_name")] == [state, name]


def test_a_disabled_port_seen_down_by_one_query_has_no_finding(triage):
    result, _ = triage(HW_4220, "1/13", **link(admin="down", state="down", name="up"))
    assert reasons(result) == {"port_name": "state_changed"} and result["findings"] == []


@pytest.mark.parametrize("lag", ["cut", "refused", "not enabled"])
@pytest.mark.parametrize("node, direct", [(NODE_A, 0), (HW_4220, 1)])
def test_addresses_without_a_verified_mlt_membership_are_not_complete(triage, node, direct, lag):
    text = TRIAGE[node]["lag"]["text"]
    reply, reason = {"cut": (fabric_engine_ssh.Result(2, text.encode(), "", "t0", "t1", complete=False), "unparsed"),
                     "refused": (REFUSED, "unsupported"), "not enabled": (text, "permission_denied")}[lag]
    queries = [query for query in QUERIES if query != "lag" or lag != "not enabled"]
    result, _ = triage(node, queries=("version", *queries), lag=reply)
    assert result["missing"] == [{"step": "lag", "reason": reason}, {"step": "mac_table", "reason": "lag_unverified"}]
    found = result["evidence"]["mac_entry"]
    assert found["status"] == "incomplete" and found["total"] is None and len(found["records"]) == direct
    assert not result["ok"] and result["verdict"] == "incomplete"


def test_a_query_outside_the_policy_is_not_sent(triage):
    enabled = [query for query in QUERIES if query != "mac_table"]
    result, wire = triage(HW_4220, queries=("version", *enabled))
    assert reasons(result) == {"mac_table": "permission_denied"} and result["verdict"] == "incomplete"
    assert wire.commands == [*VERIFIED, *(command(query, "1/11") for query in enabled)]


@pytest.mark.parametrize("fault", [{query: change} for query, change, _ in FINDINGS])
def test_the_strict_mode_keeps_the_diagnosis(triage, monkeypatch, fault):
    standard, _ = triage(HW_4220, **fault)
    monkeypatch.setattr(disclosure, "mode", lambda target: disclosure.STRICT)
    strict, _ = triage(HW_4220, call=lambda auth, port: derived_visibility.call(
        "device-a", engine.triage_port, auth, port), **fault)
    assert strict["warnings"] == ["security_mode_unverified"]
    assert {name: strict[name] for name in standard} == standard


@pytest.mark.parametrize("members, port, member", [
    (["1/1-1/4"], "1/3", True), (["1/1-1/4"], "1/5", False), (["1/1", "1/12"], "1/12", True), (["1/1"], "1/11", False),
    (["1/5/1-1/5/4"], "1/5/2", True), (["1/1-4"], "1/4", True), ([], "1/1", False)])
def test_member_ranges(members, port, member):
    assert plugin_host.xt_layer("read.triage_port_fabric_engine")._covers(members, port) is member


def test_a_session_lost_at_the_logout_is_only_a_warning(triage, monkeypatch):
    whole, _ = triage(HW_4220)

    def lost(self, *_):
        raise session.SessionError("withheld transport text", code="disconnected")

    monkeypatch.setattr(Sessions, "__exit__", lost)
    result, _ = triage(HW_4220)
    assert result.pop("warnings") == [*whole.pop("warnings"), "logout_source_transport_error"]
    for item in (result, whole):
        item.pop("captured_at", None)
    assert result == whole


def cell(width):
    return lambda number: f"{number:<{width - 1}} "


# (query, measured row, layout of the number in it, evidence, field)
NUMBERS = [
    ("port_name", "full     {1000     }Access", cell(9), "port_name", "speed_mbps"),
    ("port_l1", "half {100    }full 1000", cell(7), "port_l1", "admin_speed_mbps"),
    ("port_l1", "full {1000   }disable", cell(7), "port_l1", "oper_speed_mbps"),
    ("port_l1", "{full 1000   }disable", lambda number: f"     {number:<6} ", "port_l1", "oper_speed_mbps"),
    ("lacp_actor_port", "0        {0        }false", cell(9), "lacp_member", "attached_aggregate"),
]


@pytest.mark.parametrize("query, place, layout, evidence, field", NUMBERS)
def test_a_number_of_the_port_is_read_with_any_count_of_digits(triage, query, place, layout, evidence, field):
    """Derived: the recorded reply with one number replaced in the measured layout of its cell."""
    before, rest = place.split("{")
    measured, after = rest.split("}")
    for number in (0, 7, 42, 100, 1000, 25000, 100000):
        result, _ = triage(HW_4220, **{query: (before + measured + after, before + layout(number) + after)})
        assert result["missing"] == [], number
        assert result["evidence"][evidence]["records"][0][field] == number


@pytest.mark.parametrize("value", ["-40.0", "0.0", "7.5", "42.0", "100.0"])
def test_a_module_reading_is_read_with_any_count_of_digits(triage, value):
    # Derived like OPTICS: no recorded port has a module, so the cells follow the recorded column titles.
    row = f"1/11          -50.0     -45.0       {value:<8}105.0     110.0      Normal\n"
    text = replies(HW_4220, "1/11")["optics_temperature"].rstrip("\n") + "\n" + row
    result, _ = triage(HW_4220, optics_temperature=text)
    assert result["missing"] == [] and result["findings"] == []
    assert result["evidence"]["optics_temperature"]["records"][0]["temperature_c"] == float(value)
