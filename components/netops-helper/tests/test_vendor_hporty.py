"""Cross-family read contracts on synthetic replies, without a device."""
from types import SimpleNamespace

import pytest

from netops_helper import ip_interfaces, normalization, optics, port_errors, port_vlan, tables


PORTS = {
    "cisco_ios": ("Gi0/1", "GigabitEthernet0/1"),
    "cisco_xe": ("Gi1/0/1", "GigabitEthernet1/0/1"),
    "cisco_nxos": ("Eth1/1", "Ethernet1/1"),
    "arista_eos": ("Et1", "Ethernet1"),
    "exos": ("1:2", "1:2"),
    "juniper_junos": ("ge-0/0/1", "ge-0/0/1"),
    "juniper_junos_els": ("ge-0/0/1", "ge-0/0/1"),
}


@pytest.mark.parametrize("profile", PORTS)
def test_counter_request(profile):
    assert tuple(PORTS) == port_errors.PROFILES
    short, name = PORTS[profile]
    if profile.startswith("juniper_"):
        assert port_errors.request(profile, short) == ("interface_details", {"interface": name}, {"port": name})
        with pytest.raises(ValueError, match="interface is required"):
            port_errors.request(profile, None)
    else:
        query = "ports_rx_errors" if profile == "exos" else "interfaces_counters_errors"
        assert port_errors.request(profile, short) == (query, {}, {"port": name})
        assert port_errors.request(profile, None) == (query, {}, {})
    with pytest.raises(ValueError):
        port_errors.request(profile, "bad port")


def test_unknown_counter_profile_still_validates_names():
    assert port_errors.request("linux", "eth0") == (None, {}, {})
    with pytest.raises(ValueError):
        port_errors.request("linux", "bad port")


def counter_read(interface, enabled):
    calls = []
    replies = {
        "ports_rx_errors": "Port Rx Error Monitor\n1 A 3 0 0 0 0 0 0\n1:2 A 5 0 0 0 0 0 0",
        "ports_tx_errors": "Port Tx Error Monitor\n1 A 0 0 0 7 0 0\n1:2 A 0 0 0 9 0 0",
    }

    def read(auth, profile, query, table, params):
        calls.append((query, table, params))
        return tables.parse(profile, table, query, replies[query])

    auth = SimpleNamespace(ssh_platform="exos", enabled_queries=enabled)
    return port_errors.read(auth, interface, read), calls


@pytest.mark.parametrize("interface,expected", [
    ("1", [("1", 3, 7)]), ("1:2", [("1:2", 5, 9)]), (None, [("1", 3, 7), ("1:2", 5, 9)]),
])
def test_local_filter_after_both_reads(interface, expected):
    queries = ("ports_rx_errors", "ports_tx_errors")
    result, calls = counter_read(interface, queries)
    assert calls == [(queries[0], "interface_errors", {}), (queries[1], "interface_errors", None)]
    assert len(calls) == port_errors.read_cost("exos", interface, queries) == 2
    assert [(r["port"], r["crc"], r["tx_errors"]) for r in result["records"]] == expected
    denied, calls = counter_read(interface, queries[:1])
    assert denied["status"] == "permission_denied"
    assert len(calls) == 1 and port_errors.read_cost("exos", interface, queries[:1]) == 2


def test_prompts_leave_unknown_lines_in_coverage():
    text = "* edge.12 #\nadmin@edge> show interfaces\nadmin@edge> ...\nadmin@edge>\nunknown$"
    assert port_errors.parse("exos", text) == ([], [{"line": 5, "text": "unknown$"}])
    assert port_errors.tabular("cisco_ios", text) == ([], [{"line": 5, "text": "unknown$"}])


@pytest.mark.parametrize("profile", [None, "exos", "linux"])
def test_refusal_prefixes_keep_priority_without_platform_filter(profile):
    denied = "This user does not have permissions for this command"
    unsupported = "Method is not implemented on this platform."
    classify = normalization.output_status
    assert classify(unsupported, profile=profile) == "unsupported"
    assert classify(unsupported + "\n  " + denied, profile=profile) == "permission_denied"
    assert classify("data " + denied + "\n" + unsupported[:-1], profile=profile) == "ok"
    assert classify(denied, truncated=True, profile=profile) == "truncated"


def test_optics_payload_only_for_matching_query_and_platform():
    assert optics.payload("exos", "interface_transceiver", "", {"interface": "1"}) == {
        "optics": optics.transceiver("", "1")}
    assert optics.payload("exos", "temperature", "", None) == {"environment": optics.environment("")}
    assert optics.payload("exos", "version", "", None) == {}
    assert optics.payload("linux", "temperature", "", None) == {}


def reply(query, records, *, complete=True):
    return {"records": records, "status": "ok", "sources": [{"query": query}], "warnings": [], "unparsed": [],
            "coverage": {"complete": complete, "missing_fields": []}}


def addresses(profile, count, enabled):
    calls = []
    row = tables.record("ip_interface", interface="blue", ip="192.0.2.1")
    sources = {
        "links": [{"name": "blue", "admin_status": "up", "mac": "00:00:5e:00:53:01"}] * count,
        "routes": [],
        "vlan_summary": [{"name": "blue", "vlan_id": 10 + i} for i in range(count)],
    }

    def read(query, table):
        calls.append((query, table))
        return reply(query, sources[query])

    first = tables.BINDINGS[profile]["ip_interface"]
    return ip_interfaces.join(profile, reply(first, [row]), enabled, read), calls


@pytest.mark.parametrize("count", [0, 1, 2])
def test_only_unambiguous_names_fill_an_address(count):
    result, calls = addresses("exos", count, ("vlan_summary",))
    assert calls == [("vlan_summary", "vlan")]
    assert result["records"][0]["vlan_id"] == (10 if count == 1 else None)
    result, calls = addresses("linux", count, ("routes", "links"))
    assert calls == [("links", "interface"), ("routes", "route")]
    assert [item["query"] for item in result["sources"]] == ["addresses", "links", "routes"]
    row = result["records"][0]
    assert (row["mac"], row["admin_status"]) == (("00:00:5e:00:53:01", "up") if count == 1 else (None, None))


def test_disabled_joins_never_read():
    for profile, queries in (("exos", ["vlan_summary"]), ("linux", ["links", "routes"])):
        result, calls = addresses(profile, 1, ())
        assert calls == [] and ip_interfaces.join_queries(profile, ()) == ()
        assert result["warnings"] == [q + "_join_not_enabled" for q in queries]


def interfaces(enabled, complete):
    calls = []
    result = reply("ports", [{"name": name, "trunk": True} for name in ("1", "2", "3")])

    def read(query, table):
        calls.append((query, table))
        if query == "ports_description":
            return reply(query, [{"name": "1", "description": "uplink"}])
        return reply(query, [port_vlan.row("1", "trunk", native=10, tagged=[20]),
                             port_vlan.row("2", "access", access=30, tagged=[])], complete=complete)

    return port_vlan.join_interfaces(SimpleNamespace(enabled_queries=enabled), result, read), calls


@pytest.mark.parametrize("complete", [True, False])
def test_trunk_comes_from_membership_with_source_coverage(complete):
    result, calls = interfaces(("vlan_detail", "ports_description"), complete)
    assert calls == [("ports_description", "interface"), ("vlan_detail", "port_vlan")]
    assert [item["query"] for item in result["sources"]] == ["ports", "ports_description", "vlan_detail"]
    assert result["records"][0]["description"] == "uplink"
    assert [(r["trunk"], r["vlan_id"]) for r in result["records"]] == [(True, 10), (False, 30), (None, None)]
    assert result["coverage"]["complete"] is complete


def test_disabled_membership_never_infers_a_trunk():
    result, calls = interfaces((), True)
    assert calls == [] and not result["coverage"]["complete"]
    assert all(row["trunk"] is None for row in result["records"])
    assert result["warnings"] == ["interface_description_join_not_enabled", "interface_vlan_join_not_enabled"]
