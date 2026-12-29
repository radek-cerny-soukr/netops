"""Route attributes from captured replies. Derived cases specify the changed lines."""

from types import SimpleNamespace

import pytest

from netops_core.plugins.xt.identity import fabric_engine_ssh
from netops_core.plugins.xt.read import tables_hooks_extreme
from netops_helper import engine, tables
from test_eos_health_eos_logs_health import CAPTURES, replay
from test_eos_routing_routing import REAL as EOS_ROUTING, VENDOR
from test_exos_triage_routing import A as EXOS_A
from test_fabric_engine_public import Wire, public  # noqa: F401
from test_fabric_engine_triage_routing import A, EMPTY, FABRIC, RECORDS
from test_switch_routing_exos import EVIDENCE as EXOS, auth as exos_auth, transport
from test_tables_real_output import LAB, doc

EOS = LAB["arista_eos"][0]
BASE = {"prefix", "next_hop", "interface", "protocol", "vrf"}


def checked(result, count, status="ok", unknown=()):
    complete = status in ("ok", "empty")
    assert result["status"] == status and result["ok"] is complete
    assert result["unparsed"] == list(unknown)
    coverage = result["coverage"]
    assert coverage["complete"] is complete
    assert coverage["parsed_records"] == len(result["records"]) == count
    assert coverage["unparsed_lines"] == len(unknown)
    assert coverage.get("missing_fields", []) == []
    for row in result["records"]:
        for name in ("metric", "preference"):
            if name in row:
                assert type(row[name]) is int and row[name] >= 0
        if "best" in row:
            assert type(row["best"]) is bool
        assert "selected" not in row
    return result["records"]


def test_exos_vm():
    text = (EXOS / "vm/routes.out").read_text()
    assert tables.request("exos", "route", ip="203.0.113.1") == ("route_table", {}, {})
    rows = checked(tables.parse("exos", "route", "route_table", text), 4)
    assert rows == [
        dict(prefix=prefix, interface=vlan, protocol="connected", next_hop=None, vrf="VR-Default", metric=1, best=True)
        for prefix, vlan in [("192.0.2.0/24", "D10"), ("203.0.113.0/24", "D20"),
                             ("198.51.100.0/30", "DUO-ISC"), ("203.0.113.0/30", "DUO-KA")]
    ]
    assert tables.longest_prefix(rows, "203.0.113.1") == rows[-1:]
    text = (EXOS / "vm/routes6.out").read_text()
    checked(tables.parse("exos", "route", "ipv6_route_table", text), 0, "empty")


@pytest.mark.parametrize("operation", ["ssh_read", "switch_read"])
@pytest.mark.parametrize("vr", [None, "VR-Default", "VR-Mgmt"])
@pytest.mark.parametrize("case,count,status", [
    ("missing", 4, "unparsed"), ("wrong", 4, "unparsed"), ("duplicate", 4, "unparsed"),
    ("cut", 2, "unparsed"), ("header", 0, "unparsed"), ("compressed_only", 0, "unparsed"),
    ("empty", 0, "empty"), ("full", 4, "ok"),
])
def test_exos_ipv4_route_totals(monkeypatch, operation, vr, case, count, status):
    query = "route_table_vr" if vr else "route_table"
    params = {"vr": vr} if vr else {}
    full = (EXOS / "vm/routes.out").read_text()
    empty = (EXOS / "x440/routes_mgmt.out").read_text()
    total = "Total number of routes = 4"
    lines = full.splitlines(keepends=True)
    body = {
        "missing": full.split(total)[0],
        "wrong": full.replace(total, "Total number of routes = 9"),
        "duplicate": full.replace(total, total + "\n" + total),
        "cut": "".join(lines[:3]),
        "header": lines[0],
        "compressed_only": empty.replace("Total number of routes = 0", ""),
        "empty": empty,
        "full": full,
    }[case]
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_verified_read", lambda *args: (0, body))
    if operation == "ssh_read":
        page = engine.ssh_read(exos_auth(query), "exos", query, params, 0, 48000)
        result = page["normalized"]
        if status == "unparsed":
            assert page["status"] == "unparsed" and not result["coverage"]["complete"]
            assert "records" not in result
            return
    else:
        result = engine.switch_read(exos_auth(query), "route", **params)
    assert result["status"] == status
    assert result["coverage"]["complete"] is (status != "unparsed")
    assert result["coverage"]["parsed_records"] == count
    assert [row["interface"] for row in result["records"]] == ["D10", "D20", "DUO-ISC", "DUO-KA"][:count]
    assert all(row["vrf"] == (vr or "VR-Default") for row in result["records"])


@pytest.mark.parametrize("query", ["ipv6_route_table", "ipv6_route_table_vr"])
def test_exos_blank_ipv6_route_hook(query):
    # Check the plugin before the Helper's general blank lookup rule runs.
    ctx = SimpleNamespace(profile="exos", table="route", query=query, state="empty", facts={})
    tables_hooks_extreme.parse_state(ctx)
    assert ctx.state == "unparsed"


@pytest.mark.parametrize("body", ["", "\n"])
@pytest.mark.parametrize("vr", [None, "VR-Default", "VR-Mgmt"])
@pytest.mark.parametrize("query,ip", [("route_table", None), ("ipv6_route_table", "2001:db8::4")])
def test_exos_blank_route_reply(monkeypatch, query, ip, vr, body):
    if vr:
        query += "_vr"
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_verified_read", lambda *args: (0, body))
    result = engine.switch_read(exos_auth(query), "route", ip=ip, vr=vr)
    checked(result, 0, "unparsed")
    if ip:
        assert result["warnings"].count("blank_output_not_a_route_answer") == 1


@pytest.mark.parametrize("vr", [None, "VR-Default", "VR-Mgmt"])
def test_exos_ipv6_zero_route_total(monkeypatch, vr):
    query = "ipv6_route_table_vr" if vr else "ipv6_route_table"
    body = (EXOS / "vm/routes6.out").read_text()
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_verified_read", lambda *args: (0, body))
    result = engine.switch_read(exos_auth(query), "route", ip="2001:db8::4", vr=vr)
    checked(result, 0, "empty")


def test_exos_ssh_ipv6_routes(monkeypatch):
    query = "ipv6_route_table"
    text = (EXOS_A / "ipv6_route_table.txt").read_text()
    calls = transport(monkeypatch, "vm", query, text, 0)
    result = engine.ssh_read(exos_auth(query), "exos", query, {}, 0, 48000)
    assert calls == ["show version", "show iproute ipv6"]
    assert result["ok"] and result["complete"] and result["status"] == "ok"
    assert result["untrusted_device_output"] == text
    assert checked(result["normalized"], 2) == [
        dict(prefix=prefix, interface="V-KEEP", protocol="connected", next_hop=None,
             vrf="VR-Default", metric=1, best=True)
        for prefix in ("2001:db8:1::/64", "fe80::/64")
    ]


@pytest.mark.parametrize("query,fixture,vr,count", [
    ("route_table", "vm/routes.out", None, 4),
    ("route_table_vr", "vm/routes.out", "VR-Mgmt", 4),
    ("ipv6_route_table_vr", "vendor-ipv6.out", "VR-Mgmt", 2),
    ("ipv6_route_table", "vm/routes6.out", None, 0),
])
def test_exos_ssh_route_tables(monkeypatch, query, fixture, vr, count):
    text = (EXOS / fixture).read_text()
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_verified_read", lambda *args: (0, text))
    result = engine.ssh_read(exos_auth(query), "exos", query, {"vr": vr} if vr else {}, 0, 48000)
    assert result["ok"] and result["complete"]
    rows = checked(result["normalized"], count, "ok" if count else "empty")
    assert all(row["vrf"] == (vr or "VR-Default") for row in rows)


def test_exos_ssh_ipv6_pages_do_not_return_the_whole_table(monkeypatch):
    query = "ipv6_route_table"
    text = (EXOS_A / "ipv6_route_table.txt").read_text()
    calls = transport(monkeypatch, "vm", query, text, 0)
    target = exos_auth(query)
    first = engine.ssh_read(target, "exos", query, {}, 0, 1000)
    assert not first["complete"] and first["next_offset"]
    last = engine.ssh_read(target, "exos", query, {}, first["next_offset"], 48000, first["content_sha256"])
    assert last["complete"] and last["pagination_source"] == "cached"
    assert calls == ["show version", "show iproute ipv6"]
    assert first["untrusted_device_output"] + last["untrusted_device_output"] == text
    for page in (first, last):
        assert page["status"] == "unparsed" and not page["normalized"]["coverage"]["complete"]
        assert "records" not in page["normalized"]


@pytest.mark.parametrize("case,status", [
    ("cut", "unparsed"), ("unknown", "unparsed"), ("pager", "truncated"),
    ("refusal", "unsupported"), ("error", "unparsed"),
])
def test_exos_ssh_ipv6_incomplete_or_failed(monkeypatch, case, status):
    query = "ipv6_route_table"
    text = (EXOS / "vendor-ipv6.out").read_text()
    body, rc = {
        "cut": (text.split("Total number of routes")[0], 0),
        "unknown": (text + "unexpected line\n", 0),
        "pager": (text + "--More--\n", 0),
        "refusal": ((EXOS / "x435/ospf.out").read_text(), 0),
        "error": ("Error: command failed\n", 250),
    }[case]
    transport(monkeypatch, "vm", query, body, rc)
    result = engine.ssh_read(exos_auth(query), "exos", query, {}, 0, 48000)
    assert result["status"] == status and not result["normalized"]["coverage"]["complete"]
    assert "records" not in result["normalized"]
    if case in ("refusal", "error"):
        assert not result["ok"] and result["error_code"] == "device_cli_error"


def test_exos_marks_and_bad_metric():
    # Derived: replace the first three # marks by *, @ and no mark, set the first Mtr to zero.
    text = (EXOS / "vm/routes.out").read_text()
    text = text.replace("#d", "*d", 1).replace("#d", "@d", 1).replace("#d", " d", 1).replace("1    U", "0    U", 1)
    rows = checked(tables.parse("exos", "route", "route_table", text), 4)
    assert [(r["metric"], r["best"]) for r in rows] == [(0, True), (1, False), (1, False), (1, True)]
    # Derived: remove the second metric, leaving only the three intact rows.
    bad = text.replace("1    U", "     U", 1)
    unknown = [{"line": 3, "text": bad.splitlines()[2]}]
    kept = checked(tables.parse("exos", "route", "route_table", bad), 3, "unparsed", unknown)
    assert kept == [rows[0], *rows[2:]]


def test_exos_ipv6_pending():
    text = (EXOS / "vendor-ipv6.out").read_text()

    def parse(body):
        return tables.parse("exos", "route", "ipv6_route_table_vr", body, command="show iproute ipv6 vr VR-Mgmt")

    rows = checked(parse(text), 2)
    assert rows == [
        dict(prefix="2001:db8::/64", next_hop=None, interface="ixia", protocol="connected",
             vrf="VR-Mgmt", metric=1, best=True),
        dict(prefix="2001:db8:2:78::/64", next_hop="fe80::10", interface="ixia", protocol="ospfv3",
             vrf="VR-Mgmt", metric=50, best=True),
    ]
    # Derived: make the first gateway invalid, the second route multicast-only with Mtr 0, count one valid route.
    bad = text.replace("2001:db8::52", ":::").replace("#or", "@or").replace("50   UG", "0    UG").replace("= 2", "= 1")
    unknown = [{"line": n, "text": bad.splitlines()[n - 1]} for n in (3, 4)]
    assert checked(parse(bad), 1, "unparsed", unknown) == [dict(rows[1], metric=0, best=False)]
    # Derived: a bad header without Mtr interrupts the first route before its gateway.
    lines = text.splitlines()
    lines.insert(3, "*s 2001:db8:3::/64 U------um--f 0d:0h:1m:2s")
    bad = "\n".join(lines).replace("= 2", "= 1")
    unknown = [{"line": n, "text": lines[n - 1]} for n in (3, 4, 5)]
    assert checked(parse(bad), 1, "unparsed", unknown) == rows[1:]
    # Derived: cut after the second prefix, before its gateway and the totals.
    lines = text.splitlines()[:5]
    checked(parse("\n".join(lines)), 0, "unparsed", [{"line": n, "text": s} for n, s in enumerate(lines, 1)])


@pytest.fixture
def fabric(public, monkeypatch):  # noqa: F811
    # Fabric uses the dedicated switch_read session, outside the generic tables.parse dispatcher.
    def read(node=A, *, text=None, query="route_table", **params):
        entry = RECORDS[node][query]
        auth = public("switch_read", queries=[query], table="route", **params)
        wire = Wire(output={entry["command"]: entry["text"] if text is None else text})
        monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
        result = engine.switch_read(auth, "route", **params)
        assert wire.commands.count(entry["command"]) == 1
        return result

    return read


def test_fabric_routing_a(fabric):
    rows = checked(fabric(), 5)
    assert all(set(r) == BASE | {"cost", "next_hop_context", "metric", "preference", "best"} for r in rows)
    assert all(r["vrf"] == "GlobalRouter" and r["best"] and r["cost"] == r["metric"] for r in rows)
    assert [(r["prefix"], r["next_hop"], r["interface"], r["protocol"], r["next_hop_context"],
             r["metric"], r["preference"]) for r in rows] == [
        ("192.0.2.0/30", "192.0.2.1", "3928", "LOC", None, 1, 0),
        ("198.51.100.4/30", "198.51.100.5", "3929", "LOC", None, 1, 0),
        ("198.51.100.8/30", "192.0.2.2", "3928", "BGP", "GlobalRouter", 1, 45),
        ("203.0.113.1/32", "203.0.113.1", "0", "LOC", None, 1, 0),
        ("203.0.113.2/32", "192.0.2.2", "3928", "OSPF", "GlobalRouter", 20, 20),
    ]


def test_fabric_isis_empty(fabric):
    rows = checked(fabric(FABRIC), 2)
    assert rows[1] == dict(prefix="203.0.113.2/32", next_hop="switch-b", interface="4051", protocol="ISIS",
                           vrf="GlobalRouter", cost=1000, metric=1000, preference=7, best=True,
                           next_hop_context="GlobalRouter")
    checked(fabric(EMPTY), 0, "empty")


def test_fabric_type_and_context(fabric):
    # Derived: substitute four /32 rows and one covering /24 for the five routes, preserving the entry count.
    text = RECORDS[A]["route_table"]["text"]
    data = text[text.index("192.0.2.0"):text.index("5 out of 5")]
    paths = """203.0.113.0 255.255.255.0 192.0.2.1 - 1 3928 STAT 0 IB 1
203.0.113.2 255.255.255.255 192.0.2.2 Other 20 3928 OSPF 3 IE 8
203.0.113.2 255.255.255.255 192.0.2.3 - 0 3929 OSPF 3 IBU 0
203.0.113.2 255.255.255.255 192.0.2.4 - 20 3929 OSPF 3 IEU 8
203.0.113.2 255.255.255.255 255.255.255.255 - 1 0 STAT 3 IA 5
"""
    body = text.replace(data, paths).replace("5 Total Num of Dest", "2 Total Num of Dest")
    rows = checked(fabric(text=body, ip="203.0.113.2"), 4)
    assert [(r["next_hop"], r["best"], r["metric"]) for r in rows] == [
        ("192.0.2.2", True, 20), ("192.0.2.3", False, 0), ("192.0.2.4", False, 20), ("255.255.255.255", False, 1)]
    assert rows[0]["next_hop_context"] == "Other" and rows[1]["preference"] == 0


def test_fabric_missing_and_unknown(fabric):
    # Derived: drop OSPF PRF and append an unknown line to the capture.
    text = RECORDS[A]["route_table"]["text"].replace("OSPF 0   IB     20", "OSPF 0   IB")
    bad = text.rstrip() + "\nunknown row"
    rows = checked(fabric(text=bad), 5, "incomplete", [{"line": len(bad.splitlines())}])
    assert "preference" not in rows[-1] and rows[-1]["best"] and rows[-1]["metric"] == 20


def test_fabric_ipv6_columns(fabric):
    # Derived: insert one row before the IPv6 total and change the zero count to one.
    text = RECORDS[A]["ipv6_routes"]["text"]
    line = "2001:db8:1::/64 fe80::1 - 3928 OSPF 9 123 E 17"
    text = text.replace("0 out of 0", line + "\n1 out of 1")
    rows = checked(fabric(text=text, query="ipv6_routes", address_family="ipv6"), 1)
    assert rows == [dict(prefix="2001:db8:1::/64", next_hop="fe80::1", interface="3928", protocol="OSPF",
                         vrf="GlobalRouter", cost=9, metric=9, best=True, preference=17, next_hop_context=None)]
    # Derived: the same data below an unrecognized trailing column layout.
    changed = text.replace("TYPE PREF", "PREF TYPE")
    row, = checked(fabric(text=changed, query="ipv6_routes", address_family="ipv6"), 1)
    assert set(row) == BASE | {"cost", "metric", "next_hop_context"}


def test_eos_lookup_and_table():
    text = (EOS / "route_lookup_ospf.txt").read_text()
    assert tables.request("arista_eos", "route", ip="203.0.113.129")[:2] == ("route_lookup", {"address": "203.0.113.129"})
    route, = checked(tables.parse("arista_eos", "route", "route_lookup", text), 1)
    assert route == dict(prefix="203.0.113.129/32", next_hop="192.0.2.1", interface="Vlan10",
                         protocol="ospf", vrf="default", preference=110, metric=11)
    text = (EOS / "route_table.txt").read_text()
    rows = checked(tables.parse("arista_eos", "route", "route_table", text), 8)
    assert tables.longest_prefix(rows, "203.0.113.129") == [route]
    assert [(r["protocol"], r.get("preference"), r.get("metric")) for r in rows] == [
        ("static", 1, 0), ("connected", None, None), ("connected", None, None), ("ospf", 110, 11),
        ("connected", None, None), ("ospf", 110, 11), ("ospf", 110, 11), ("connected", None, None)]
    assert all(set(r) == (BASE if r["protocol"] == "connected" else BASE | {"metric", "preference"}) for r in rows)


def test_eos_inline_and_vrf():
    # Derived: append a direct prefix with [0/0], then switch VRF and repeat the direct prefix without the pair.
    text = doc("arista_eos", "route_lookup_ecmp")
    text += "\nC 192.0.2.0/24 [0/0]\n  directly connected, Vlan10\nVRF: blue\nC 192.0.2.0/24 is directly connected, Vlan20"
    rows = checked(tables.parse("arista_eos", "route", "route_table", text), 6)
    assert [(r["next_hop"], r["preference"], r["metric"]) for r in rows[:3]] == [
        ("198.51.100.254", 1, 0), ("198.51.100.2", 110, 20), ("198.51.100.3", 110, 20)]
    assert set(rows[3]) == set(rows[5]) == BASE and rows[5]["vrf"] == "blue"
    assert rows[4]["preference"] == rows[4]["metric"] == 0 and rows[4]["next_hop"] is None


def test_eos_ipv6_ecmp_and_cut():
    text = VENDOR["ipv6_route_table"]["text"]
    rows = checked(tables.parse("arista_eos", "route", "ipv6_route_table", text), 5)
    assert [r["interface"] for r in rows] == ["Vlan3601", "Vlan3602", "Vlan3608", "Vlan3610", "Vlan3611"]
    assert all(r["preference"] == 10 and r["metric"] == 20 for r in rows)
    # Derived: repeat the prefix without its next hops.
    prefix = next(s for s in text.splitlines() if s.startswith("O "))
    cut = text + prefix + "\n"
    unknown = [{"line": len(cut.splitlines()), "text": prefix}]
    assert checked(tables.parse("arista_eos", "route", "ipv6_route_table", cut), 5, "unparsed", unknown) == rows


def test_eos_ipv6_disabled():
    text = (EOS_ROUTING / "ipv6_route_table_ro.out").read_text()
    checked(tables.parse("arista_eos", "route", "ipv6_route_table", text), 0, "not_applicable")


def test_eos_missing_hops(monkeypatch):
    # Derived: cut the OSPF lookup before its via line. Check both table and lookup diagnostics.
    entry = CAPTURES["route_lookup_ospf_ro"]
    cut = entry["text"].rsplit("via ", 1)[0].rstrip() + "\n"
    checked(tables.parse("arista_eos", "route", "route_lookup", cut), 0, "empty")
    summary = replay(monkeypatch, entry, cut)["route_lookup_summary"]
    assert summary["state"] == "incomplete" and summary["unreadable_lines"] == 1
    assert summary["routes"] == [] and summary["matched_prefix"] is None


def test_exos_refused():
    # Derived: replay the recorded X435 OSPF command refusal as the route command's reply.
    text = (EXOS / "x435/ospf.out").read_text()
    checked(tables.parse("exos", "route", "route_table", text), 0, "unsupported")
